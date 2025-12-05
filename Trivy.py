import subprocess
import json
from pathlib import Path


def scan_with_trivy(path: str):
    """
    Executa o Trivy e retorna um relatório estruturado.
    Adicionado Debugging para o output raw.
    """
    try:
        cmd = [
            "trivy", "fs",
            "--scanners", "vuln,secret,misconfig",
            "--format", "json", 
            path
        ]
        
        print(f"Executando comando: {' '.join(cmd)}\n")
        
        result = subprocess.run(cmd, capture_output=True, text=True, encoding='utf-8')

        if result.returncode != 0:
            print(f"ERRO DE EXECUÇÃO TRIVY (CODE {result.returncode}):\n{result.stderr}")
            return None

        if not result.stdout:
            print("AVISO: Trivy não retornou dados no stdout. (Verifique o caminho e a existência de arquivos de dependência)")
            return None # Retorna None se o output estiver vazio

        try:
            raw_data = json.loads(result.stdout)
            
            # --- DEBUGGING CRÍTICO ---
            print("\n--- INÍCIO DO OUTPUT RAW DO TRIVY ---")
            # Imprime as chaves principais do JSON para confirmar que há dados
            print(f"Chaves no JSON RAW: {list(raw_data.keys())}")
            # Se 'Results' estiver vazio, o Trivy não achou o que escanear
            print(f"Número de 'Results' encontrados: {len(raw_data.get('Results', []))}")
            print("------------------------------------\n")
            # --------------------------
            
        except json.JSONDecodeError as e:
            print(f"Erro ao decodificar JSON. O output não é JSON válido: {e}")
            print(f"Primeiros 200 caracteres do output: {result.stdout[:200]}")
            return None

        # A função clean_trivy_output deve retornar um dicionário {}
        return clean_trivy_output(raw_data)

    except FileNotFoundError:
        print("Erro: Trivy não está instalado ou não está no PATH.")
        return None
    except Exception as e:
        print(f"Um erro inesperado ocorreu: {e}")
        return None
    
def clean_trivy_output(data):
    cleaned = []

    for result in data.get("Results", []):
        vulns = result.get("Vulnerabilities", [])
        for v in vulns:
            cleaned.append({
                "target": result.get("Target"),
                "package": v.get("PkgName"),
                "installed_version": v.get("InstalledVersion"),
                "severity": v.get("Severity"),
                "vulnerability_id": v.get("VulnerabilityID"),
                "description": v.get("Title") or v.get("Description", ""),
                "fixed_version": v.get("FixedVersion"),
                "data_source": v.get("PrimaryURL"),
            })
    
    return cleaned


# Exemplo de uso:
if __name__ == "__main__":
    path_scan = r"C:/Users/h3nri/Documents/GitClone_Branch/agentes-ia"
    result = scan_with_trivy(path_scan)
    print(json.dumps(result, indent=2))
