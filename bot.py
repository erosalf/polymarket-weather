"""
bot.py — Polymarket Weather Bot
================================
Orquesta scanner → executor.

Uso:
  python3 bot.py                   # escanea hoy, dry-run si POLY_DRY_RUN=1
  python3 bot.py --tomorrow        # escanea mañana (para cron 07:00 UTC)
  python3 bot.py --json            # salida JSON compacta (para >> signals.log)
  python3 bot.py --dry-run         # fuerza dry-run independientemente del .env
  python3 bot.py --no-execute      # escanea pero no envía órdenes
  python3 bot.py --date 2026-08-15 # fecha específica
  python3 bot.py --city "Londres"  # solo una ciudad
  python3 bot.py --tomorrow --json # modo cron estándar

Flags combinables:
  python3 bot.py --tomorrow --json --dry-run >> signals.log

Cron (07:00 UTC):
  0 7 * * * cd /path/to/polymarket-weather && python3 bot.py --tomorrow --json >> signals.log 2>&1
"""

import argparse
import datetime
import json
import os
import sys

import scanner as sc

# ── Args ─────────────────────────────────────────────────────────────────────

def parse_args():
    p = argparse.ArgumentParser(
        description="Polymarket Weather Bot — escanea y ejecuta órdenes"
    )
    p.add_argument(
        "--tomorrow", action="store_true",
        help="Escanea el mercado de mañana (recomendado para cron a 07:00 UTC)"
    )
    p.add_argument(
        "--date",
        help="Fecha específica en formato YYYY-MM-DD"
    )
    p.add_argument(
        "--json", action="store_true", dest="json_out",
        help="Imprime salida en JSON (útil para >> signals.log)"
    )
    p.add_argument(
        "--dry-run", action="store_true", dest="dry_run",
        help="Muestra órdenes pero no las envía (fuerza POLY_DRY_RUN=1)"
    )
    p.add_argument(
        "--no-execute", action="store_true", dest="no_execute",
        help="Sólo escanea, no intenta ejecutar órdenes"
    )
    p.add_argument(
        "--city",
        help="Filtra por nombre de ciudad (ej: 'Londres', 'Madrid')"
    )
    p.add_argument(
        "--min-edge", type=float, default=None,
        help=f"Override MIN_EDGE (default: {sc.MIN_EDGE})"
    )
    p.add_argument(
        "--max-stake", type=float, default=None,
        help=f"Override MAX_STAKE_USDC (default: {sc.MAX_STAKE_USDC})"
    )
    return p.parse_args()


# ── Main ─────────────────────────────────────────────────────────────────────

def main():
    args = parse_args()

    # ── Fecha objetivo ──
    if args.date:
        try:
            target_date = datetime.date.fromisoformat(args.date)
        except ValueError:
            print(f"Fecha inválida: {args.date}. Usa formato YYYY-MM-DD.", file=sys.stderr)
            sys.exit(1)
    elif args.tomorrow:
        target_date = datetime.date.today() + datetime.timedelta(days=1)
    else:
        target_date = datetime.date.today()

    # ── Overrides de parámetros ──
    if args.min_edge is not None:
        sc.MIN_EDGE = args.min_edge
    if args.max_stake is not None:
        sc.MAX_STAKE_USDC = args.max_stake

    # ── Dry run ──
    if args.dry_run:
        os.environ["POLY_DRY_RUN"] = "1"

    # ── Filtro de ciudad ──
    original_cities = dict(sc.CITIES)
    if args.city:
        if args.city not in sc.CITIES:
            known = ", ".join(sc.CITIES.keys())
            print(f"Ciudad '{args.city}' desconocida. Opciones: {known}", file=sys.stderr)
            sys.exit(1)
        sc.CITIES = {args.city: sc.CITIES[args.city]}

    # ── Scan ──
    verbose = not args.json_out
    signals = sc.scan(date=target_date, verbose=verbose)

    # Restaurar cities por si se reusa el módulo
    sc.CITIES = original_cities

    if not signals:
        if args.json_out:
            print(json.dumps({
                "ts":      datetime.datetime.utcnow().isoformat() + "Z",
                "date":    str(target_date),
                "signals": [],
                "orders":  [],
            }))
        return 0

    # ── Ejecutar órdenes ──
    orders = []
    if not args.no_execute:
        try:
            from executor import Config, place_all_signals
            cfg = Config()
            if verbose:
                print(f"\nEjecutando {len(signals)} orden(es) "
                      f"{'[DRY RUN]' if cfg.dry_run else ''}...")
            results = place_all_signals(signals, cfg=cfg)
            orders = results
        except ImportError:
            if verbose:
                print("\n[INFO] executor.py no encontrado — sólo escaneo.")
        except RuntimeError as e:
            if verbose:
                print(f"\n[WARN] No se pudo inicializar executor: {e}")
                print("       Ejecuta 'cp .env.example .env' y rellena POLY_PRIVATE_KEY.")
    else:
        if verbose:
            print("\n[--no-execute] Escaneo completado, sin enviar órdenes.")

    # ── Salida JSON ──
    if args.json_out:
        def _serialize(obj):
            if isinstance(obj, datetime.date):
                return str(obj)
            if isinstance(obj, bytes):
                return obj.hex()
            raise TypeError(f"No serializable: {type(obj)}")

        output = {
            "ts":      datetime.datetime.utcnow().isoformat() + "Z",
            "date":    str(target_date),
            "signals": [
                {
                    "city":        s["city"],
                    "metar":       s["metar"],
                    "bucket":      s["bucket"],
                    "price":       round(s["price"], 4),
                    "prob_bot":    round(s["prob_bot"], 4),
                    "edge":        round(s["edge"], 4),
                    "t_raw":       s["t_raw"],
                    "t_corrected": s["t_corrected"],
                    "stake_usdc":  s["stake_usdc"],
                    "roi_pct":     round(s["roi_if_win"], 1),
                    "token_id":    s["token_id"],
                    "calibrated":  s.get("calibrated", True),
                }
                for s in signals
            ],
            "orders": [
                {
                    "city":   o["signal"]["city"],
                    "bucket": o["signal"]["bucket"],
                    "ok":     o["ok"],
                    "error":  o.get("error"),
                }
                for o in orders
            ],
        }
        print(json.dumps(output, default=_serialize))

    return 0


if __name__ == "__main__":
    sys.exit(main())
