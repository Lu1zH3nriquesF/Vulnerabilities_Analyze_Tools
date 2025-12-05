import asyncio
import json
import tempfile
import os


# -----------------------------------------------------------------------------------
# 1) Gerar SBOM com SYFT (ASSÍNCRONO)
# -----------------------------------------------------------------------------------
async def generate_sbom_with_syft(path: str):
    process = await asyncio.create_subprocess_exec(
        "syft", path, "-o", "json",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE
    )

    stdout, stderr = await process.communicate()

    if stderr:
        print("SYFT erro:", stderr.decode(errors="ignore"))

    if not stdout:
        print("SYFT não retornou nada")
        return None

    return json.loads(stdout.decode(errors="ignore"))


# -----------------------------------------------------------------------------------
# 2) Salvar SBOM em arquivo temporário (necessário para Windows)
# -----------------------------------------------------------------------------------
def save_sbom_temp(sbom: dict):
    fd, path = tempfile.mkstemp(suffix=".json", prefix="sbom_")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(sbom, f, indent=2)
    return path


# -----------------------------------------------------------------------------------
# 3) Executar GRYPE lendo o arquivo SBOM (ASSÍNCRONO)
# -----------------------------------------------------------------------------------
async def scan_vulnerabilities_with_grype(sbom_path: str):
    process = await asyncio.create_subprocess_exec(
        "grype", sbom_path, "-o", "json",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE
    )

    stdout, stderr = await process.communicate()

    if stderr:
        print("GRYPE erro:", stderr.decode(errors="ignore"))

    if not stdout:
        print("GRYPE não retornou JSON")
        return None

    return json.loads(stdout.decode(errors="ignore"))


# -----------------------------------------------------------------------------------
# 4) Limpeza segura da saída do GRYPE
# -----------------------------------------------------------------------------------
def clean_grype_output(data):
    cleaned = []

    for item in data.get("matches", []):
        vuln = item.get("vulnerability", {})
        artifact = item.get("artifact", {})

        fix_versions_list = vuln.get("fix", {}).get("versions", [])
        fix_version = fix_versions_list[0] if fix_versions_list else None

        cleaned.append({
            "id": vuln.get("id"),
            "severity": vuln.get("severity"),
            "description": vuln.get("description"),
            "package": artifact.get("name"),
            "version": artifact.get("version"),
            "type": artifact.get("type"),
            "fix_version": fix_version,
            "data_source": vuln.get("dataSource")
        })

    return cleaned


# -----------------------------------------------------------------------------------
# 5) Processo completo assíncrono
# -----------------------------------------------------------------------------------
async def analyze_path(path: str):
    print("🔍 Gerando SBOM...")
    sbom = await generate_sbom_with_syft(path)
    if not sbom:
        return []

    print("📄 Salvando SBOM temporário...")
    sbom_path = save_sbom_temp(sbom)

    print("🛡 Rodando GRYPE...")
    raw = await scan_vulnerabilities_with_grype(sbom_path)

    print("🧹 Limpando dados...")
    cleaned = clean_grype_output(raw or {})

    print("🗑 Removendo arquivo temporário...")
    os.remove(sbom_path)

    return cleaned


# -----------------------------------------------------------------------------------
# 6) Execução
# -----------------------------------------------------------------------------------
if __name__ == "__main__":
    import asyncio

    path = r"C:/Users/h3nri/Documents/Teste_Vulnerabilidade"

    cleaned = asyncio.run(analyze_path(path))
    print(json.dumps(cleaned, indent=2, ensure_ascii=False))
