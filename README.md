# szl-drift

Origin-drift receipts. **Not a second flagship.**

<!-- szl:header v1 -->
<!-- Native identity: szl-brand@4309f6fce89179331b0b3ed8c99494e76c5be256; Orbit v2 icon. -->
<p>
  <a href="https://github.com/szl-holdings">
    <img src="https://raw.githubusercontent.com/szl-holdings/szl-brand/4309f6fce89179331b0b3ed8c99494e76c5be256/kit/logos/orbit-v2/suite/szl-icon-32.svg" alt="SZL Holdings — Orbit v2" width="32" height="32" />
  </a>
</p>

**Control before action. Evidence after.**

[Product](https://a-11-oy.com) · [Proof](https://a11oy.net) · [GitHub organization](https://github.com/szl-holdings)
<!-- /szl:header -->

Compares:

| Origin | Probe | Meaning |
|---|---|---|
| Product | `https://a-11-oy.com/api/a11oy/v1/honest` + `/readyz` | Runtime doctrine + readiness |
| Proof | `https://a11oy.net/health.json` | Static GitHub Pages document. Not DSSE-LIVE. |
| Preview | Ring 1 kernel catalog | This surface is not the product origin |

A `200` from product `/readyz` is **not** a production certificate. Factory bind `AO-2026-08-29-001` still holds that certificate **CLOSED**.

## Scope and data boundary

szl-drift provides origin-drift receipts by comparing the product, proof, and preview origins. Clinical scope and data acceptance are UNKNOWN. The excerpt does not establish that the repository is non-clinical, restricts PHI or patient data, or is synthetic-only.

## Run

```bash
python3 probe.py
```

Exit `0` always prints JSON. Missing, malformed, or non-object origin responses populate `errors`;
a known HTTP status is retained. No upstream response can set `certified_production_ready` to true.

The scheduled `verdict.py drift-report.json` check fails when an origin did not
answer HTTP 200 or its response was rejected by the probe. A 200 response with
malformed JSON, a non-object body, or an oversized body remains an alert. A
passing verdict does not evaluate doctrine values or certify production readiness.

## Honesty

- Doctrine v11 LOCKED
- Λ = Conjecture 1
- locked-8 paints only when live `locked_formula_count === 8`
- Warhacker v1.0.0 is archived
- Apache-2.0

Interactive verify stays on [a-11-oy.com/verify](https://a-11-oy.com/verify).

Estate on Hugging Face: models, datasets and Spaces are published under the [SZLHOLDINGS](https://huggingface.co/SZLHOLDINGS) org.

## What this is NOT

- szl-drift is not a second flagship.
- A `200` from product `/readyz` is not a production certificate; factory bind `AO-2026-08-29-001` still holds that certificate `CLOSED`.
- The proof origin's `health.json` is a static GitHub Pages document, not DSSE-LIVE.
- The preview origin is a Ring 1 kernel catalog, not the product origin.
- No upstream response can set `certified_production_ready` to true.
- A passing verdict does not evaluate doctrine values or certify production readiness.
- The scheduled verdict fails when an origin does not answer HTTP 200 or its response is rejected; a `200` response with malformed JSON, a non-object body, or an oversized body remains an alert.

## License

Apache-2.0 — see [LICENSE](LICENSE).
