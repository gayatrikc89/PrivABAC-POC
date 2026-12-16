// Gas measurement for a snarkjs-exported Groth16 verifier on a local EVM.
// Method mirrors the PD-CTZB harness: deployment = execution (incl. code deposit)
// + 53,000 creation + calldata; verification = execution + 21,000 intrinsic +
// EIP-2028 calldata, cold access sets, EIP-3529 refund cap.
import fs from 'node:fs';
import path from 'node:path';
import solc from 'solc';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const { utils } = require('ethers');
const evmMod = await import('@ethereumjs/evm');
const createEVM = evmMod.createEVM || ((o) => evmMod.EVM.create(o));
import { Address, hexToBytes } from '@ethereumjs/util';

const INTRINSIC = 21_000n;
const calldataGas = (d) => d.reduce((s, b) => s + (b === 0 ? 4 : 16), 0);

async function main() {
  const buildDir = process.argv[2];
  const verifierPath = path.join(buildDir, 'Verifier.sol');
  const proof = JSON.parse(fs.readFileSync(path.join(buildDir, 'proof.json'), 'utf8'));
  const pubs = JSON.parse(fs.readFileSync(path.join(buildDir, 'public.json'), 'utf8'));

  // --- compile ---
  const input = {
    language: 'Solidity',
    sources: { 'Verifier.sol': { content: fs.readFileSync(verifierPath, 'utf8') } },
    settings: {
      optimizer: { enabled: true, runs: 200 },
      evmVersion: 'paris',
      outputSelection: { '*': { '*': ['abi', 'evm.bytecode.object'] } },
    },
  };
  const out = JSON.parse(solc.compile(JSON.stringify(input)));
  const errors = (out.errors || []).filter((e) => e.severity === 'error');
  if (errors.length) throw new Error(errors.map((e) => e.formattedMessage).join('\n'));
  const contractName = Object.keys(out.contracts['Verifier.sol']).find((n) => /Verifier$/.test(n));
  const c = out.contracts['Verifier.sol'][contractName];
  const bytecode = hexToBytes('0x' + c.evm.bytecode.object);
  const iface = new utils.Interface(c.abi);

  // --- EVM ---
  const evm = await createEVM();
  const caller = new Address(new Uint8Array(20).fill(0x11));
  const block = () => ({ number: 1n, timestamp: 1_700_000_000n, difficulty: 0n, prevRandao: new Uint8Array(32), gasLimit: 30_000_000n, baseFeePerGas: 0n });

  const dep = await evm.runCall({ data: bytecode, caller, gasLimit: 30_000_000n, block: block() });
  if (!dep.createdAddress) throw new Error('deploy failed: ' + dep.execResult.exceptionError?.error);
  const deployGas = Number(dep.execResult.executionGasUsed) + 53_000 + calldataGas(bytecode);
  const code = await (evm.stateManager.getCode ? evm.stateManager.getCode(dep.createdAddress) : evm.stateManager.getContractCode(dep.createdAddress));

  // --- verify ---
  const a = proof.pi_a.slice(0, 2);
  // snarkjs exports Fp2 points with the coordinates swapped relative to the
  // Solidity verifier's expected calldata order.
  const b = [[proof.pi_b[0][1], proof.pi_b[0][0]], [proof.pi_b[1][1], proof.pi_b[1][0]]];
  const cc = proof.pi_c.slice(0, 2);
  const data = hexToBytes(iface.encodeFunctionData('verifyProof', [a, b, cc, pubs]));

  const res = await evm.runCall({ to: dep.createdAddress, caller, data, gasLimit: 30_000_000n, block: block() });
  if (process.env.DEBUG) console.error('exception', res.execResult.exceptionError, 'ret', res.execResult.returnValue?.length, 'gas', res.execResult.executionGasUsed);
  if (res.execResult.exceptionError) throw new Error('verify reverted: ' + res.execResult.exceptionError.error);
  const ret = utils.defaultAbiCoder.decode(['bool'], res.execResult.returnValue);
  const execGas = Number(res.execResult.executionGasUsed) + Number(INTRINSIC);
  const cdGas = calldataGas(data);
  const refund = Number(res.execResult.gasRefund ?? 0n);
  const refundApplied = Math.min(refund, Math.floor((execGas + cdGas) / 5));
  const total = execGas + cdGas - refundApplied;

  console.log(JSON.stringify({
    circuit: path.basename(buildDir),
    solc: solc.version(),
    contract: contractName,
    deploy_gas: deployGas,
    deployed_code_bytes: code.length,
    verify_ok: ret[0],
    verify_gas_exec_plus_intrinsic: execGas,
    verify_gas_calldata: cdGas,
    verify_gas_refund: refundApplied,
    verify_gas_total: total,
    public_signals: pubs.length,
    calldata_bytes: data.length,
  }, null, 2));
}

main().catch((e) => { console.error(e); process.exit(1); });
