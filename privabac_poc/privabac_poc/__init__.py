"""PrivABAC TLSNotary prototype harness.

This package is not production cryptography. It is a measurement and integration
harness for the paper's end-to-end flow. The TLSNotary proof verifier is an
adapter boundary: fixture mode validates schema only, while production mode
should invoke the upstream TLSNotary verifier or verifier-server API.
"""

__all__ = ["crypto", "tlsnotary_adapter", "protocol", "demo"]
