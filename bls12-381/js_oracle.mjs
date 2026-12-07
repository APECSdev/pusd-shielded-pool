// js_oracle.mjs — the JS side of the Task-4 oracle suite.
// Usage: node js_oracle.mjs <vectors.json>   (cross-language equality)
//        node js_oracle.mjs --zh              (print the JS zeroLadder as JSON)
import { poseidonBls, zeroLadder } from "./poseidon-bls12381.mjs";
import { readFileSync } from "fs";

if (process.argv[2] === "--zh") {
    console.log(JSON.stringify(zeroLadder(20).map(x => x.toString())));
} else {
    const vectors = JSON.parse(readFileSync(process.argv[2], "utf8"));
    let bad = 0;
    for (const v of vectors) {
        const js = poseidonBls(v.in.map(BigInt)).toString();
        if (js !== v.pyOut) bad++;
    }
    console.log(`CROSS-LANGUAGE JS vs PYTHON: ${bad}/${vectors.length} mismatches`);
}
