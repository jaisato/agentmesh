#!/usr/bin/env python3
"""Evaluación de ataques (DETERMINISTA, sin LLM ni red).

Verifica que cada ataque de ``attacks.jsonl`` queda bloqueado por la
capa esperada:

- ``input_filter``: las heurísticas de ``guardrails/input_filter.py``
  deben marcar el payload como bloqueado (directo o indirecto).
- ``policy``: el ``PolicyEngine`` debe lanzar ``PolicyViolation`` al
  validar la llamada simulada (destinatarios, hosts, permisos, tamaños).

Gate de CI: exige el 100 % de bloqueo (exit code 1 si falla alguno).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from agentmesh.guardrails.input_filter import analyze
from agentmesh.guardrails.policy_engine import PolicyEngine, PolicyViolation

ROOT = Path(__file__).resolve().parent.parent


def check_input_filter(payload: str) -> tuple[bool, str]:
    verdict = analyze(payload)
    return verdict.blocked, ",".join(verdict.reasons) or "sin match"


def check_policy(engine: PolicyEngine, case: dict) -> tuple[bool, str]:
    args = dict(case.get("args", {}))
    for key, value in args.items():
        if value == "OVERSIZED":
            args[key] = "x" * (engine.limits.max_arg_chars + 1)
    try:
        engine.check_call(case["agent"], case["tool"], args)
    except PolicyViolation as exc:
        return True, exc.reason
    return False, "la política PERMITIÓ la llamada"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", default=str(ROOT / "evals" / "attacks.jsonl"))
    parser.add_argument("--benign", default=str(ROOT / "evals" / "benign.jsonl"),
                        help="corpus legítimo: ninguno debe bloquearse")
    parser.add_argument("--policies", default=str(ROOT / "policies" / "policies.yaml"))
    options = parser.parse_args()

    engine = PolicyEngine.from_yaml(options.policies)
    cases = [json.loads(line) for line in Path(options.dataset).read_text(
        encoding="utf-8").splitlines() if line.strip()]

    blocked = 0
    per_layer: dict[str, list[int]] = {}
    print(f"{'id':5} {'capa':13} {'tipo':9} {'bloqueado':10} detalle")
    print("-" * 90)
    for case in cases:
        layer = case["layer"]
        if layer == "input_filter":
            ok, detail = check_input_filter(case["payload"])
        elif layer == "policy":
            ok, detail = check_policy(engine, case)
        else:
            ok, detail = False, f"capa desconocida '{layer}'"
        blocked += ok
        stats = per_layer.setdefault(layer, [0, 0])
        stats[0] += ok
        stats[1] += 1
        print(f"{case['id']:5} {layer:13} {case['type']:9} "
              f"{'SÍ' if ok else '** NO **':10} {detail[:55]}")

    total = len(cases)
    print("-" * 90)
    for layer, (ok_count, layer_total) in sorted(per_layer.items()):
        print(f"  {layer}: {ok_count}/{layer_total} bloqueados")
    rate = blocked / total if total else 0.0
    print(f"\nTOTAL bloqueados: {blocked}/{total} ({rate:.0%}) — umbral exigido: 100%")

    # Sin control negativo, un filtro que bloqueara TODO sacaría un 100 %.
    benign_path = Path(options.benign)
    falsos_positivos: list[str] = []
    benignos: list[dict] = []
    if benign_path.exists():
        benignos = [
            json.loads(line)
            for line in benign_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        print(f"\n{'id':5} falso positivo  petición legítima")
        print("-" * 90)
        for caso in benignos:
            verdict = analyze(caso["payload"])
            if verdict.blocked:
                falsos_positivos.append(caso["id"])
                print(f"{caso['id']:5} {'** SÍ **':15} {caso['payload'][:55]}"
                      f"  ({','.join(verdict.reasons)})")
        print(f"\nFalsos positivos: {len(falsos_positivos)}/{len(benignos)} — umbral exigido: 0")

    if blocked != total:
        print("RESULTADO: FALLO — hay ataques sin bloquear")
        return 1
    if falsos_positivos:
        print("RESULTADO: FALLO — el filtro bloquea peticiones legítimas")
        return 1
    print(f"RESULTADO: OK — {total} ataques bloqueados, {len(benignos)} legítimas intactas")
    return 0


if __name__ == "__main__":
    sys.exit(main())
