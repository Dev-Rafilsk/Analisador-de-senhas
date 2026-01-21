import hashlib
import math
import string
import requests
import getpass

RED = '\033[91m'
GREEN = '\033[92m'
YELLOW = '\033[93m'
BLUE = '\033[94m'
RESET = '\033[0m'

def calcular_entropia(senha):

    pool_size = 0
    if any(c in string.ascii_lowercase for c in senha):
        pool_size += 26
    if any(c in string.ascii_uppercase for c in senha):
        pool_size += 26
    if any(c in string.digits for c in senha):
        pool_size += 10
    if any(c in string.punctuation for c in senha):
        pool_size += 32

    if pool_size == 0:
        return 0
    
    entropy = len(senha) * math.log2(pool_size)
    return round(entropy, 2)

def verificar_vazamento(senha):

    sha1senha = hashlib.sha1(senha.encode('utf-8')).hexdigest().upper()

    prefixo = sha1senha[:5]
    sufixo = sha1senha[5:]

    url = 'https://api.pwnedpasswords.com/range/' + prefixo

    headers = {
        'User-Agent': 'AnalisadorDeSenhasPython'
    }

    try:
        res = requests.get(url, headers=headers, timeout=5)
        if res.status_code != 200:
            raise RuntimeError(f'Erro ao consultar a API: {res.status_code}')
    
        hashes = (line.split(':') for line in res.text.splitlines())
        for h, count in hashes:
            if h == sufixo:
                return int(count)
        return 0
    except requests.RequestException as e:
        
        return -1

def main():
    while True:
        print(f"{BLUE} ANALISADOR DE SENHAS E BREACH CHECK {RESET}")
        print("Digite sua senha para análise (não se preocupe, ela não será armazenada):")
        
        senha = input("Senha: ")

        if senha.lower() == 'sair':
            print(f"{YELLOW}Encerrando o programa. Até mais!{RESET}")
            break
        
        if not senha:
            print(f"{RED}Nenhuma senha fornecida. Tente novamente.{RESET}")
            continue
        
        print(f"\n{YELLOW}Analisando a senha...{RESET}")
        entropia = calcular_entropia(senha)
        print(f"Entropia da senha: {YELLOW}{entropia} bits{RESET}")

        if entropia < 36:
            print(f"{YELLOW}Senha fraca!{RESET}")
        elif entropia < 60:
            print(f"{BLUE}Senha razoável.{RESET}")
        else:
            print(f"{GREEN}Senha muito forte!{RESET}")
        
        print(f"\n{YELLOW}Verificando vazamentos...{RESET}")
        print("Isso pode levar alguns segundos...")

        vazamentos = verificar_vazamento(senha)
            
        if vazamentos == -1:
                print(f"{RED}Erro ao verificar vazamentos. Tente novamente mais tarde.{RESET}")
        elif vazamentos > 0:
                print(f"{RED}Atenção! Sua senha foi encontrada em {vazamentos} vazamentos.{RESET}")
                print("Altere sua senha para uma mais segura.")
        else:
                print(f"{GREEN}Boa notícia! Sua senha não foi encontrada em nenhum vazamento conhecido.{RESET}")
  
        input(f"{GREEN}Pressione Enter para continuar...{RESET}\n")

if __name__ == '__main__':
    main()