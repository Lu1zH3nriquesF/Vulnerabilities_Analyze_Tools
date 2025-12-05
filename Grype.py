import subprocess
import json



def scan_with_grype(path: str):
    try:
        result = subprocess.run(
            ["grype", path, "-o", "json"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        if result.returncode != 0:
            raise Exception(f"Error to try execute Grype: {result.stderr}")
        
        raw_json = json.loads(result.stdout)
        return clean_grype_output(raw_json)
    
    except FileNotFoundError:
        print("Error: Grype isn't installed or not in the PATH")
        return None
    
def clean_grype_output(data):
    cleaned = []

    for match in data.get("matches", []):
        vuln = match.get("vulnerability", {})
        artifact = match.get("artifact", {})

        cleaned.append({
            "package": artifact.get("name"),
            "version_installed": artifact.get("version"),
            "severity": vuln.get("severity"),
            "vulnerability_id": vuln.get("id"),
            "description": vuln.get("description", "").split(".")[0] + ".",  # resumo curto
            "fix_version": vuln.get("fix", {}).get("versions", [None])[0],
            "link": vuln.get("dataSource")
        })

    return cleaned
    
if __name__ == "__main__":
    folder = r"C:/Users/h3nri/Desktop/Project_Car_Store/Project_Car_Store_Front/car-store"
    result = scan_with_grype(folder)
    print(json.dumps(result, indent=4))
