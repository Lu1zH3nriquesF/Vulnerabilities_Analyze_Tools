import subprocess
import json

def scan_with_syft(path: str):
    try:
        # Executa o Syft gerando SBOM em JSON
        result = subprocess.run(
            ["syft", path, "-o", "json"],
            capture_output=True,
            text=True
        )

        if result.returncode != 0:
            print("Erro ao executar Syft:", result.stderr)
            return None
        
        sbom = json.loads(result.stdout)
        return clean_syft_output(sbom)

    except FileNotFoundError:
        print("Erro: Syft não está instalado ou não está no PATH.")
        return None


def clean_syft_output(sbom: dict):
    cleaned = []

    for artifact in sbom.get("artifacts", []):
        cleaned.append({
            "name": artifact.get("name"),
            "version": artifact.get("version"),
            "type": artifact.get("type"),
        })

    return cleaned


# Exemplo de uso
if __name__ == "__main__":
    result = scan_with_syft("C:/Users/h3nri/Desktop/Project_Car_Store/Project_Car_Store_Front/car-store")
    print(json.dumps(result, indent=2))
