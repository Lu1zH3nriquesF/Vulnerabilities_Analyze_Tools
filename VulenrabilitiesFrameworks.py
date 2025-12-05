import asyncio
import json
import tempfile
import os

# ===================================================================================
# MÓDULO 1: SYFT + GRYPE (DEPENDÊNCIAS E VULNERABILIDADES SCA)
# ===================================================================================

async def generate_sbom_with_syft(path: str):
    """Gera o SBOM usando Syft."""
    process = await asyncio.create_subprocess_exec(
        "syft", path, "-o", "json",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE
    )
    stdout, stderr = await process.communicate()
    
    if stderr and b"error" in stderr.lower():
        print(f"[SYFT LOG]: {stderr.decode(errors='ignore')[:200]}...") # Log curto

    if not stdout:
        return None
    return json.loads(stdout.decode(errors="ignore"))

def save_sbom_temp(sbom: dict):
    """Salva SBOM em arquivo temporário."""
    fd, path = tempfile.mkstemp(suffix=".json", prefix="sbom_")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(sbom, f, indent=2)
    return path

async def scan_vulnerabilities_with_grype(sbom_path: str):
    """Analisa o SBOM com Grype."""
    process = await asyncio.create_subprocess_exec(
        "grype", f"sbom:{sbom_path}", "-o", "json",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE
    )
    stdout, stderr = await process.communicate()
    
    if not stdout:
        return None
    return json.loads(stdout.decode(errors="ignore"))

def clean_grype_output(data):
    """Padroniza saída do Grype."""
    cleaned = []
    for item in data.get("matches", []):
        vuln = item.get("vulnerability", {})
        artifact = item.get("artifact", {})
        fix_versions = vuln.get("fix", {}).get("versions", [])
        
        cleaned.append({
            "tool": "Grype",
            "category": "SCA",
            "severity": vuln.get("severity"),
            "id": vuln.get("id"),
            "description": vuln.get("description"),
            "file/package": artifact.get("name"),
            "line": "N/A",
            "message": f"Package {artifact.get('name')} version {artifact.get('version')} has vuln.",
            "fix": fix_versions[0] if fix_versions else None
        })
    return cleaned

async def run_sca_pipeline(path: str):
    """Orquestra Syft -> Grype."""
    print("📦 [SCA] Iniciando Syft...")
    sbom = await generate_sbom_with_syft(path)
    if not sbom: return []
    
    sbom_path = save_sbom_temp(sbom)
    
    print("🛡 [SCA] Iniciando Grype...")
    raw_grype = await scan_vulnerabilities_with_grype(sbom_path)
    
    os.remove(sbom_path) # Limpeza
    return clean_grype_output(raw_grype or {})


# ===================================================================================
# MÓDULO 2: SEMGREP (SAST - ANÁLISE ESTÁTICA DE CÓDIGO)
# ===================================================================================

async def run_semgrep(path: str):
    """Roda Semgrep com configuração auto."""
    print("🔬 [SAST] Iniciando Semgrep...")
    
    # --quiet evita logs de progresso no stdout, --json garante saida estruturada
    cmd = ["semgrep", "scan", path, "--config", "auto", "--json", "--quiet"]
    
    process = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE
    )
    stdout, stderr = await process.communicate()

    if not stdout:
        # Semgrep as vezes joga output no stderr se não achar config
        return []

    try:
        data = json.loads(stdout.decode(errors="ignore"))
    except json.JSONDecodeError:
        return []

    return clean_semgrep_output(data)

def clean_semgrep_output(data):
    """Padroniza saída do Semgrep."""
    cleaned = []
    results = data.get("results", [])
    
    for item in results:
        extra = item.get("extra", {})
        cleaned.append({
            "tool": "Semgrep",
            "category": "SAST",
            "severity": extra.get("severity"),
            "id": item.get("check_id"),
            "description": extra.get("message"),
            "file/package": item.get("path"),
            "line": item.get("start", {}).get("line"),
            "message": extra.get("message"),
            "fix": None
        })
    return cleaned


# ===================================================================================
# MÓDULO 3: GITLEAKS (SEGREDOS E CREDENCIAIS)
# ===================================================================================

async def run_gitleaks(path: str):
    """Roda Gitleaks e salva report em arquivo temporário."""
    print("🔑 [SECRETS] Iniciando Gitleaks...")
    
    # Criar arquivo temporário para o report
    fd, report_path = tempfile.mkstemp(suffix=".json", prefix="gitleaks_")
    os.close(fd) # Fecha o descritor, vamos deixar o gitleaks escrever nele

    # Gitleaks detect retorna exit code 1 se achar leaks (o que é bom para nós), 
    # então não devemos lançar exceção no subprocesso.
    cmd = [
        "gitleaks", "detect", 
        "--source", path, 
        "--report-path", report_path,
        "--report-format", "json",
        "--no-git", # Útil se analisar pasta que não é repo git inicializado
        "--verbose"
    ]

    process = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE, # Ignorar stdout para não sujar terminal
        stderr=asyncio.subprocess.PIPE
    )
    await process.communicate()

    # Ler o arquivo gerado
    results = []
    try:
        if os.path.exists(report_path) and os.path.getsize(report_path) > 0:
            with open(report_path, "r", encoding="utf-8") as f:
                results = json.load(f)
    except Exception as e:
        print(f"Erro lendo gitleaks: {e}")
    finally:
        if os.path.exists(report_path):
            os.remove(report_path)

    return clean_gitleaks_output(results)

def clean_gitleaks_output(data):
    """Padroniza saída do Gitleaks."""
    cleaned = []
    # Gitleaks retorna uma lista direta, não um dict com chaves
    if not isinstance(data, list):
        return []

    for item in data:
        cleaned.append({
            "tool": "Gitleaks",
            "category": "Secrets",
            "severity": "CRITICAL", # Secrets são quase sempre críticos
            "id": item.get("RuleID"),
            "description": item.get("Description"),
            "file/package": item.get("File"),
            "line": item.get("StartLine"),
            "message": f"Secret found: {item.get('RuleID')}",
            "fix": "Rotate secret and remove from history"
        })
    return cleaned


# ===================================================================================
# ORQUESTRADOR PRINCIPAL
# ===================================================================================

async def analyze_full_path(path: str):
    print(f"\n🚀 Iniciando varredura completa em: {path}\n" + "-"*60)
    
    # Executa as 3 tarefas simultaneamente (ASSÍNCRONO REAL)
    results = await asyncio.gather(
        run_sca_pipeline(path), # Syft + Grype
        run_semgrep(path),      # Semgrep
        run_gitleaks(path)      # Gitleaks
    )
    
    # Results é uma tupla: (lista_grype, lista_semgrep, lista_gitleaks)
    combined = {
        "dependency_vulnerabilities": results[0],
        "code_security_issues": results[1],
        "hardcoded_secrets": results[2],
        "summary": {
            "total_dependencies_vulns": len(results[0]),
            "total_code_issues": len(results[1]),
            "total_secrets": len(results[2])
        }
    }
    
    return combined

if __name__ == "__main__":
    # Ajuste o caminho conforme necessário
    target_path = r"C:/Users/h3nri/Documents/Teste_Vulnerabilidade"
    
    # Se o caminho não existir, avisa
    if not os.path.exists(target_path):
        print(f"❌ Caminho não encontrado: {target_path}")
    else:
        final_report = asyncio.run(analyze_full_path(target_path))
        print("\n🏁 Análise Concluída! JSON Resultante:\n")
        print(json.dumps(final_report, indent=2, ensure_ascii=False))
        