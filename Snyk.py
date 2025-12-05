import os
import requests

SNYK_TOKEN = os.getenv("SNYK_TOKEN")
ORG_ID = "bcf4a3fb-e4d3-4157-ad2c-a6a120c3e1ed"

def listar_vulnerabilidades():
    url = f"https://api.snyk.io/rest/orgs/{ORG_ID}/issues?version=2024-08-13"

    headers = {
        "Authorization": f"token {SNYK_TOKEN}",
        "Content-Type": "application/json"
    }

    response = requests.get(url, headers=headers)

    if response.status_code != 200:
        print("Erro:", response.status_code, response.text)
        return

    data = response.json()

    print("\n📌 Vulnerabilidades encontradas:\n")

    for issue in data.get("data", []):
        attrs = issue["attributes"]
        print(f"- {attrs['title']} | Severidade: {attrs['severity']}")
        print(f"  ID: {issue['id']}")
        print()

if __name__ == "__main__":
    listar_vulnerabilidades()
