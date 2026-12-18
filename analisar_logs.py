import json
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from statistics import mean


BASE_DIR = Path(__file__).resolve().parent
LOG_FILE = BASE_DIR / "Atv-logs" / "2milha.jsonl"
REPORT_FILE = BASE_DIR / "ANALISE.md"
JSON_FILE = BASE_DIR / "resultado_analise.json"


def percentile(values, percentage):
    if not values:
        return None
    ordered = sorted(values)
    index = max(0, round((percentage / 100) * (len(ordered) - 1)))
    return ordered[index]


def top(counter, limit=10):
    return counter.most_common(limit)


def main():
    levels = Counter()
    services = Counter()
    routes = Counter()
    statuses = Counter()
    countries = Counter()
    environments = Counter()
    events = Counter()
    methods = Counter()
    hosts = Counter()
    user_agents = Counter()
    service_durations = defaultdict(list)
    route_durations = defaultdict(list)
    trace_spans = Counter()
    trace_statuses = defaultdict(set)
    purchases = {}
    security_events = Counter()
    suspicious_routes = Counter()
    total_lines = 0
    malformed_lines = 0
    first_timestamp = None
    last_timestamp = None

    with LOG_FILE.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                malformed_lines += 1
                continue

            total_lines += 1
            timestamp = record.get("timestamp")
            if timestamp:
                if first_timestamp is None or timestamp < first_timestamp:
                    first_timestamp = timestamp
                if last_timestamp is None or timestamp > last_timestamp:
                    last_timestamp = timestamp

            level = record.get("level")
            service = record.get("service")
            route = record.get("route")
            status = record.get("status")
            duration = record.get("duration_ms")
            event = record.get("event")
            trace_id = record.get("trace_id")

            if level:
                levels[level] += 1
            if service:
                services[service] += 1
            if route:
                routes[route] += 1
            if status is not None:
                statuses[str(status)] += 1
            if record.get("country"):
                countries[record["country"]] += 1
            if record.get("environment"):
                environments[record["environment"]] += 1
            if event:
                events[event] += 1
            if record.get("method"):
                methods[record["method"]] += 1
            if record.get("host"):
                hosts[record["host"]] += 1
            if record.get("user_agent"):
                user_agents[record["user_agent"]] += 1

            if isinstance(duration, (int, float)):
                if service:
                    service_durations[service].append(duration)
                if route:
                    route_durations[route].append(duration)

            if trace_id:
                trace_spans[trace_id] += 1
                if status is not None:
                    trace_statuses[trace_id].add(str(status))

            if route and (
                "passwd" in route.lower()
                or "or%20" in route.lower()
                or "1=1" in route.lower()
                or "1%3d1" in route.lower()
                or "%27%20or%20" in route.lower()
            ):
                suspicious_routes[route] += 1

            if event == "purchase_completed":
                order_id = record.get("order_id")
                value = record.get("order_value")
                if order_id and isinstance(value, (int, float)):
                    purchases[order_id] = value

            status_int = status if isinstance(status, int) else None
            if status_int in (401, 403, 429) or event in (
                "login_failed",
                "authentication_failed",
                "rate_limit_exceeded",
                "unauthorized",
                "forbidden",
            ):
                security_events[
                    f"status_{status_int}" if status_int in (401, 403, 429) else event
                ] += 1
            if status_int and status_int >= 500:
                security_events[f"status_{status_int}"] += 1

    error_4xx = sum(count for status, count in statuses.items() if status.startswith("4"))
    error_5xx = sum(count for status, count in statuses.items() if status.startswith("5"))
    successful = sum(
        count for status, count in statuses.items() if status.startswith("2")
    )

    service_latency = {}
    for service, durations in service_durations.items():
        service_latency[service] = {
            "count": len(durations),
            "avg_ms": round(mean(durations), 2),
            "p95_ms": percentile(durations, 95),
            "p99_ms": percentile(durations, 99),
            "max_ms": max(durations),
        }

    route_latency = {}
    for route, durations in route_durations.items():
        route_latency[route] = {
            "count": len(durations),
            "avg_ms": round(mean(durations), 2),
            "p95_ms": percentile(durations, 95),
            "p99_ms": percentile(durations, 99),
            "max_ms": max(durations),
        }

    revenue = round(sum(purchases.values()), 2)
    multi_span_traces = sum(1 for count in trace_spans.values() if count > 1)
    traces_with_4xx = sum(
        1
        for trace_id, observed in trace_statuses.items()
        if any(status.startswith("4") for status in observed)
    )
    traces_with_5xx = sum(
        1
        for trace_id, observed in trace_statuses.items()
        if any(status.startswith("5") for status in observed)
    )

    result = {
        "source": str(LOG_FILE),
        "period": {"first": first_timestamp, "last": last_timestamp},
        "records": {
            "valid": total_lines,
            "malformed": malformed_lines,
            "total_lines": total_lines + malformed_lines,
        },
        "traffic": {
            "levels": dict(levels),
            "services": dict(top(services)),
            "routes": dict(top(routes)),
            "statuses": dict(statuses),
            "countries": dict(top(countries)),
            "methods": dict(methods),
            "hosts": dict(top(hosts)),
            "events": dict(top(events)),
            "environments": dict(environments),
            "unique_traces": len(trace_spans),
            "multi_span_traces": multi_span_traces,
        },
        "errors": {
            "2xx": successful,
            "4xx": error_4xx,
            "5xx": error_5xx,
            "traces_with_4xx": traces_with_4xx,
            "traces_with_5xx": traces_with_5xx,
        },
        "latency": {
            "by_service": service_latency,
            "by_route": route_latency,
        },
        "transactions": {
            "completed_purchase_events": len(purchases),
            "revenue_sum": revenue,
        },
        "security": {
            "http_indicators": dict(security_events),
            "suspicious_routes": dict(suspicious_routes),
        },
        "top_user_agents": dict(top(user_agents, 10)),
    }

    JSON_FILE.write_text(
        json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    def ranked_lines(mapping, suffix=""):
        return "\n".join(
            f"- `{key}`: {value}{suffix}"
            for key, value in sorted(mapping.items(), key=lambda item: (-item[1], item[0]))
        )

    def latency_lines(mapping):
        lines = []
        for name, metrics in sorted(
            mapping.items(), key=lambda item: item[1]["p95_ms"], reverse=True
        ):
            lines.append(
                f"- `{name}`: media {metrics['avg_ms']} ms; p95 "
                f"{metrics['p95_ms']} ms; p99 {metrics['p99_ms']} ms; "
                f"maximo {metrics['max_ms']} ms"
            )
        return "\n".join(lines)

    report = f"""# Analise dos logs

## Resumo executivo

- Periodo observado: `{first_timestamp}` ate `{last_timestamp}`.
- Registros validos: **{total_lines:,}**.
- Linhas malformadas: **{malformed_lines:,}**.
- Respostas 2xx: **{successful:,}**.
- Respostas 4xx: **{error_4xx:,}**.
- Respostas 5xx: **{error_5xx:,}**.
- Traces distintos: **{len(trace_spans):,}**.
- Traces com mais de um span: **{multi_span_traces:,}**.
- Compras concluidas distintas: **{len(purchases):,}**.
- Receita registrada em `purchase_completed`, somada por `order_id`: **R$ {revenue:,.2f}**.

## Tráfego e erros

### Status HTTP
{ranked_lines(statuses)}

### Niveis
{ranked_lines(levels)}

### Principais servicos
{ranked_lines(dict(top(services)))}

### Principais rotas
{ranked_lines(dict(top(routes)))}

### Paises
{ranked_lines(dict(top(countries)))}

### Metodos
{ranked_lines(methods)}

## Latencia por serviço

{latency_lines(service_latency)}

## Latencia por rota

{latency_lines(route_latency)}

## Transacoes e segurança

- Eventos `purchase_completed`: **{len(purchases):,}** pedidos distintos.
- Receita: **R$ {revenue:,.2f}**.
- Traces com status 4xx: **{traces_with_4xx:,}**.
- Traces com status 5xx: **{traces_with_5xx:,}**.
- Indicadores de segurança encontrados:

{ranked_lines(security_events)}

- Rotas suspeitas observadas:

{ranked_lines(suspicious_routes)}

- Funil de compra observado:
  - `checkout_received`: **{events["checkout_received"]:,}**
  - `checkout_started`: **{events["checkout_started"]:,}**
  - `stock_reserved`: **{events["stock_reserved"]:,}**
  - `payment_authorized`: **{events["payment_authorized"]:,}**
  - `purchase_completed`: **{events["purchase_completed"]:,}**

## Arquivos gerados

- `resultado_analise.json`: dados estruturados da análise.
- `analisar_logs.py`: roteiro reproduzível da análise.

## Metodo

O arquivo foi processado linha a linha em JSONL. Percentis foram calculados pelos valores observados de `duration_ms`. A receita considera apenas eventos `purchase_completed` e evita duplicar o mesmo `order_id`.
"""
    REPORT_FILE.write_text(report, encoding="utf-8")


if __name__ == "__main__":
    main()
