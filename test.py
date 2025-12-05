import os

def check_file_status_vulneravel(filename):
    """
    Função VULNERÁVEL a OS Command Injection.
    A entrada do usuário (filename) é inserida diretamente na string do comando.
    """
    
    # >>> PONTO CRÍTICO: Usando f-string ou concatenação para construir o comando.
    # O comando é 'echo' e depois executa o comando que o atacante injetou
    command = f"echo Analisando arquivo: {filename}"
    
    print(f"Executando comando: {command}")
    
    try:
        # A função os.system executa o comando diretamente no shell do sistema operacional.
        os.system(command) 
    except Exception as e:
        print(f"Erro na execução do sistema: {e}")

# --- Ataque Simulado ---

# 1. Uso normal
# check_file_status_vulneravel("config.ini")

# 2. ATAQUE DE INJEÇÃO DE COMANDO: O atacante insere um ponto-e-vírgula (;) ou 
#    dois 'ands' (&&) para encadear um novo comando.
#    Valor Inserido: config.ini; ls -la
malicious_input = "config.ini; ls -la"
print("\n--- Teste de Injeção de Comando OS ---")
check_file_status_vulneravel(malicious_input)

# Comando resultante (executado pelo sistema): 
# echo Analisando arquivo: config.ini; ls -la
# O shell executa o 'echo' e em seguida executa o comando 'ls -la' (listar arquivos)
# no seu servidor.