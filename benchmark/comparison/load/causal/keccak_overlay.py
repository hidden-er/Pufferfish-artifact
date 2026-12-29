"""Use Keccak-256 for v1 protocol commitments without editing the pinned checkout."""

import hashlib
import json
from pathlib import Path


def keccak_overlay(source, work):
    """Return Go replacements and a standalone overlay for independent recovery."""
    pins = json.loads(Path(__file__).with_name("upstream.json").read_text())
    pins["core/account.go"] = "40bb48f6680f5476d6d4e76392a2ba70e22a766d8da17fc6329c5d1461a5485d"
    replacements = {}
    for name in ("core/account.go", "core/transaction.go", "core/block.go",
                 "consensus_shard/pbft_all/toolFuncs.go"):
        path = source.resolve() / name
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != pins[name]:
            raise ValueError(f"v1 source differs: {name}")
        text = data.decode()
        if text.count('"crypto/sha256"') != 1 or text.count("sha256.Sum256(") != 1:
            raise ValueError(f"unexpected v1 digest call: {name}")
        modified = work.resolve() / ("keccak_" + path.name)
        modified.write_text(
            text.replace('"crypto/sha256"', '"github.com/ethereum/go-ethereum/crypto"')
                .replace("sha256.Sum256(", "crypto.Keccak256Hash(")
        )
        replacements[str(path)] = str(modified)
    (work / "keccak.json").write_text(json.dumps({"Replace": replacements}))
    return replacements
