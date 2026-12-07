#!/bin/bash
# build_oracles.sh — compile the four circuit-oracle check circuits.
set -e
cd /root/bls-test
mkdir -p build_oracle/bls_t3 build_oracle/bls_t5 build_oracle/bn_t3 build_oracle/bn_t5

cat > build_oracle/bls_t3/p2c_t3.circom <<'EOF'
pragma circom 2.1.6;
include "../../circuits/poseidon_bls12381.circom";

template P2C() {
    signal input in[2];
    signal input out;
    component p = Poseidon(2);
    p.inputs[0] <== in[0];
    p.inputs[1] <== in[1];
    out === p.out;
}
component main {public [in, out]} = P2C();
EOF

cat > build_oracle/bls_t5/p2c_t5.circom <<'EOF'
pragma circom 2.1.6;
include "../../circuits/poseidon_bls12381.circom";

template P4C() {
    signal input in[4];
    signal input out;
    component p = Poseidon(4);
    p.inputs[0] <== in[0];
    p.inputs[1] <== in[1];
    p.inputs[2] <== in[2];
    p.inputs[3] <== in[3];
    out === p.out;
}
component main {public [in, out]} = P4C();
EOF

cat > build_oracle/bn_t3/p2c_t3.circom <<'EOF'
pragma circom 2.1.6;
include "../../node_modules/circomlib/circuits/poseidon.circom";

template P2C() {
    signal input in[2];
    signal input out;
    component p = Poseidon(2);
    p.inputs[0] <== in[0];
    p.inputs[1] <== in[1];
    out === p.out;
}
component main {public [in, out]} = P2C();
EOF

cat > build_oracle/bn_t5/p2c_t5.circom <<'EOF'
pragma circom 2.1.6;
include "../../node_modules/circomlib/circuits/poseidon.circom";

template P4C() {
    signal input in[4];
    signal input out;
    component p = Poseidon(4);
    p.inputs[0] <== in[0];
    p.inputs[1] <== in[1];
    p.inputs[2] <== in[2];
    p.inputs[3] <== in[3];
    out === p.out;
}
component main {public [in, out]} = P4C();
EOF

./circom build_oracle/bls_t3/p2c_t3.circom --wasm -p bls12381 -o build_oracle/bls_t3/ 2>&1 | grep -E "Written|error" || true
./circom build_oracle/bls_t5/p2c_t5.circom --wasm -p bls12381 -o build_oracle/bls_t5/ 2>&1 | grep -E "Written|error" || true
./circom build_oracle/bn_t3/p2c_t3.circom --wasm -p bn128 -o build_oracle/bn_t3/ 2>&1 | grep -E "Written|error" || true
./circom build_oracle/bn_t5/p2c_t5.circom --wasm -p bn128 -o build_oracle/bn_t5/ 2>&1 | grep -E "Written|error" || true
echo "ORACLE CIRCUITS BUILT"
