pragma circom 2.1.6;
include "./ark_poseidon.circom";

template ArkPoseidonMulti() {
    signal input domain;
    signal input in1[1];
    signal input in2[2];
    signal input in3[3];
    signal input in4[4];
    signal input in5[5];
    signal input in6[6];
    signal output o1;
    signal output o2;
    signal output o3;
    signal output o4;
    signal output o5;
    signal output o6;

    component h1 = ArkPoseidonHash(1);
    component h2 = ArkPoseidonHash(2);
    component h3 = ArkPoseidonHash(3);
    component h4 = ArkPoseidonHash(4);
    component h5 = ArkPoseidonHash(5);
    component h6 = ArkPoseidonHash(6);

    h1.domain <== domain; h2.domain <== domain; h3.domain <== domain;
    h4.domain <== domain; h5.domain <== domain; h6.domain <== domain;
    for (var i = 0; i < 1; i++) h1.inputs[i] <== in1[i];
    for (var i = 0; i < 2; i++) h2.inputs[i] <== in2[i];
    for (var i = 0; i < 3; i++) h3.inputs[i] <== in3[i];
    for (var i = 0; i < 4; i++) h4.inputs[i] <== in4[i];
    for (var i = 0; i < 5; i++) h5.inputs[i] <== in5[i];
    for (var i = 0; i < 6; i++) h6.inputs[i] <== in6[i];

    o1 <== h1.out; o2 <== h2.out; o3 <== h3.out;
    o4 <== h4.out; o5 <== h5.out; o6 <== h6.out;
}
component main = ArkPoseidonMulti();
