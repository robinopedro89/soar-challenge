## Mini SOAR Async Challenge

Este proyecto implementa un pequeño pipeline SOAR que:

- **Ingesta** una alerta en formato JSON.
- **Normaliza** los campos en una estructura interna de incidente.
- **Enriquece IOCs** usando ficheros de Threat Intelligence locales (sin llamadas a Internet).
- **Triages** el incidente (severidad, supresión por allowlists, tags, MITRE ATT&CK).
- **Responde** simulando el aislamiento de dispositivo (escribe en un log).
- **Genera salidas**:
  - JSON normalizado del incidente.
  - Resumen para analistas en Markdown (Jinja2).
  - Log de acciones de aislamiento.

### Estructura relevante

- `alerts/`
  - `sentinel.json`
  - `sumologic.json`
- `configs/`
  - `connectors.yml`
  - `mitre_map.yml`
  - `allowlists.yml`
- `mocks/it/`
  - `anomali_ip_1.2.3.4.json`
  - `defender_ti_domain_bad.example.net.json`
  - `reversinglabs_sha256_7b1f4c2d16e0a0b43cbae2f9a9c2dd7e2bb3a0aaad6c0ad66b341f8b7deadbe0.json`
- `main.py` – entrypoint del pipeline.
- `out/`
  - `incidents/` – salidas JSON.
  - `summaries/` – resúmenes Markdown.
  - `isolation.log` – log de acciones de aislamiento.

### Requisitos

- Python 3.10+.

Instalar dependencias:

```bash
cd chalenge
python -m venv .venv
.venv\Scripts\activate  # En Windows PowerShell
pip install -r requirements.txt
```

### Ejecución

Ejemplo con alerta de Sentinel:

```bash
python main.py alerts/sentinel.json
```

Ejemplo con alerta de Sumo Logic:

```bash
python main.py alerts/sumologic.json
```

El programa:

1. Lee el JSON de alerta.
2. Normaliza los indicadores en una lista de `{type, value}`.
3. Enriquecer cada IOC con ficheros locales de TI (según `configs/connectors.yml`).
4. Calcula severidad, bucket, tags y supresión usando `allowlists.yml`.
5. Asigna técnicas MITRE ATT&CK con `mitre_map.yml`.
6. Si aplica, simula aislamiento de dispositivo escribiendo en `out/isolation.log`.
7. Escribe:
   - `out/incidents/<incident_id>.json`
   - `out/summaries/<incident_id>.md`

### Detalles de lógica

- **Normalización**:
  - `incident.source_alert` mantiene el JSON original.
  - `incident.asset` incluye `device_id`, `hostname` e `ip` si existen.
  - `incident.indicators` es una lista de:
    - `{"type": "ipv4|domains|urls|sha256", "value": "..."}`.
- **Enriquecimiento TI**:
  - Se construyen nombres de archivo por patrón:
    - `anomali_ipv4_<IP>.json`
    - `defender_ti_domains_<DOMAIN>.json`
    - `reversinglabs_sha256_<HASH>.json`
  - Cada proveedor se mapea a:
    - `verdict`: `malicious|suspicious|clean|unknown`
    - `score`: 0–100
  - El riesgo final por IOC usa:
    - Peor `verdict` de entre los proveedores (malicious > suspicious > clean > unknown).
    - Máximo `score`.
    - `sources`: lista de proveedores que aportan datos.
- **Allowlists**:
  - `allowlists.yml` define:
    - Indicadores permitidos por tipo (ipv4, domains, urls, sha256).
    - `device_ids` permitidos para saltar la respuesta de aislamiento.
  - Si un IOC está allowlisted:
    - `indicator.allowlisted = true`.
    - Se resta 25 puntos a la severidad.
    - Se añade tag `allowlisted`.
  - Si **todos** los IOCs están allowlisted:
    - `severity = 0`.
    - Tag `suppressed`.
    - `triage.suppressed = true`.
    - Se omite la respuesta (no se aísla dispositivo).
- **Cálculo de severidad**:
  - Base por tipo de alerta (`alert.type`):
    - `Malware = 70`
    - `Phishing = 60`
    - `Beaconing = 65`
    - `CredentialAccess = 75`
    - `C2 = 80`
    - Cualquier otro: `40`
  - Boosts por TI:
    - `+20` si algún IOC tiene `verdict == malicious`.
    - `+10` si no hay maliciosos pero sí `suspicious`.
    - `+5` por cada IOC adicional `malicious|suspicious` más allá del primero (máx. `+20`).
  - Restas por allowlist:
    - `-25` puntos por cada IOC allowlisted.
  - Se clamp a `0..100`.
  - Buckets:
    - `0` → `Suppressed`
    - `1–39` → `Low`
    - `40–69` → `Medium`
    - `70–89` → `High`
    - `90–100` → `Critical`
- **MITRE ATT&CK**:
  - `configs/mitre_map.yml` mapea tipos de alerta a técnicas.
  - Si el tipo no está mapeado, usa `defaults`.
- **Respuesta (aislamiento)**:
  - Si `severity >= 70`, hay `asset.device_id` y **no** está allowlisted como dispositivo:
    - Se añade línea a `out/isolation.log`:
      - `<ISO-TS> isolate device_id=<ID> incident=<INCIDENT_ID> result=isolated`
    - Se añade acción en `incident.actions`.

### Timeline

El incidente mantiene `timeline` con etapas:

- `"ingest"` – lectura y normalización.
- `"enrich"` – enriquecimiento de IOCs.
- `"triage"` – cálculo de severidad, bucket, tags, MITRE.
- `"respond"` – aislamiento (si se ejecuta).


