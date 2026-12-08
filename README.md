# Ysy.security

**Endpoint guard minimalista para Windows — WPF + PowerShell 5.1, sem instalação, sem dependências, sem nuvem.**

![painel](docs/panel.png)

Varre arquivos por hash conhecido, extensão dupla, comportamento de script e entropia de binário,
dá um **veredito por pontuação** (para não acusar o que não é vírus) e avisa no canto da tela
com um cartão discreto no mesmo idioma visual do painel.

---

## Por que existe

Antivírus de vitrine costuma fazer uma coisa só: casar um padrão e gritar "trojan".
Isso enche a tela de falso positivo e treina o usuário a ignorar o aviso.

Aqui a regra é outra: **nenhum sinal decide sozinho**. Cada achado soma pontos, cada contexto
desconta, e o corte é por faixa. `IEX` sozinho vale 12. `IEX` que baixa de um IP cru e executa
vale 80. `Invoke-WebRequest` num instalador que roda `Expand-Archive` vale 0.

---

## Como abrir

Requisitos: Windows 10 ou 11. PowerShell 5.1 já vem no sistema. Nada para instalar.

| Arquivo | Quando usar |
|---|---|
| **`Iniciar Ysy.security.vbs`** | **recomendado** — abre sem piscar console nenhum |
| `Criar Atalho.vbs` | cria atalho na área de trabalho apontando para o `.vbs` |
| `Iniciar Ysy.security.cmd` | alternativa, mas o Windows pisca um console por um instante |
| `Ysy.Scan.ps1` | verificação sem interface, para o Agendador de Tarefas |

Duplo clique no `.vbs`.

> **Baixou o ZIP do GitHub?** O Windows marca os arquivos como "vindos da internet" e o
> PowerShell pode recusar. Desbloqueie uma vez, na pasta extraída:
>
> ```powershell
> Get-ChildItem -Recurse | Unblock-File
> ```

---

## Telas

| Abertura | Aviso de ameaça |
|---|---|
| ![boot](docs/boot.png) | ![aviso](docs/toast.png) |

O aviso entra deslizando 26px da direita com `QuinticEase`, cresce de 0,965 para 1 a partir do
canto inferior direito, o contorno do escudo **se desenha** em 640ms, o glifo entra em 430ms.
Sai deslizando mais 16px e a pilha se reacomoda. Hover levanta 3px e acende a borda.
Clique em qualquer ponto dispensa.

A cor da gravidade nunca pinta o cartão — aparece só no escudo, na marca antes do rótulo,
no fio de progresso e na linha de varredura.

---

## Como a detecção funciona

O motor é o `Ysy.Detect.ps1`, carregado pelos três caminhos: varredura, proteção em tempo real
e verificação agendada. Uma regra, um lugar.

**Faixas**

| Faixa | Pontos | Leitura |
|---|---|---|
| seguro | 0 a 24 | ruído |
| baixo | 25 a 44 | olhe se quiser |
| médio | 45 a 64 | suspeito |
| alto | 65 a 84 | provável ameaça |
| crítico | 85+ | ameaça |

Hash conhecido não passa por pontuação — vai direto para a quarentena.

**O que soma**

| Sinal | Peso |
|---|---|
| shell remoto (`mimikatz`, `meterpreter`, reverse shell) | +70 |
| nota de resgate | +70 |
| desliga defesas (AMSI, Defender, sombras de volume) | +60 |
| base64 que vira execução | +34 |
| injeta em outro processo | +30 |
| baixa da rede **e** executa o que baixou | +30 |
| hook de teclado | +28 |
| nome imita documento (`foto.jpg.exe`) | +22 |
| minerador | +20 |
| persistência (`schtasks`, `Run`, serviço) | +20 |
| blob base64 gigante | +20 |
| entropia ≥ 7,5 num binário | +14 |
| execução dinâmica (`IEX`) | +12 |
| binário sem assinatura digital | +12 |
| download pela rede | +8 |

**O que desconta**

| Contexto | Peso |
|---|---|
| assinatura digital válida | −40 |
| está em `Program Files`, `Windows`, `ProgramData\Microsoft` | −25 |
| está em `node_modules`, `.git`, `venv`, `site-packages`… | −20 |
| instala pacote (`Expand-Archive`, `winget`, `npm i`, `pip install`) | −18 |
| usa `Add-Type -AssemblyName`, `Set-StrictMode` | −12 |
| tem bloco de ajuda (`.SYNOPSIS`, `<# #>`) | −10 |

**Três travas contra falso positivo**

1. **Um sinal só não passa de médio.** Chegou a alto com um único sinal — e não é shell nem
   ransomware — volta para médio.
2. **Instalador não é dropper.** Se baixa, executa e ainda instala pacote por `https`, o bônus
   de "baixa e executa" cai de 30 para 10.
3. **Antivírus não é vírus.** Arquivo com quatro ou mais tabelas de regra (`Rx = '...'`) é o
   próprio scanner e passa direto.

**Medido nesta máquina, mesma varredura, mesmo disco:**

| Versão | Arquivos | Ameaças |
|---|---|---|
| padrão isolado (v1.3) | 12.110 | 9 |
| pontuação (v1.4) | 12.124 | 1 |

O único achado restante era uma cópia antiga do próprio Ysy guardada em `%TEMP%`.

---

## Silenciar uma pasta

Edite `signatures.json` e coloque o caminho em `allow_paths`. Aceita curinga:

```json
{
  "allow_paths": [
    "C:\\Meu Projeto\\*",
    "D:\\Jogos\\Mods\\*"
  ]
}
```

---

## Arquivos

| Arquivo | O que é |
|---|---|
| `Ysy.Security.ps1` | a interface (WPF) e o motor de varredura |
| `Ysy.Detect.ps1` | o motor de veredito — compartilhado |
| `Ysy.Scan.ps1` | verificação sem interface, para o Agendador de Tarefas |
| `signatures.json` | hashes conhecidos, pastas ignoradas, lista de exceções |
| `Iniciar Ysy.security.vbs` | launcher sem console |
| `Criar Atalho.vbs` | cria atalho na área de trabalho |
| `LEIA-ME.md` | manual detalhado do app |

`logs\ysy.log` guarda o histórico com a pontuação e os sinais de cada achado.
`quarantine\` guarda o arquivo movido (`.q`) e um JSON com o caminho original.

---

## Limites conhecidos

- **Não é um antivírus de verdade.** Não tem driver, não intercepta I/O, não tem base de
  assinaturas atualizada. É heurística sobre conteúdo e contexto.
- **Não substitui o Microsoft Defender.** Rode os dois.
- Os scripts são PowerShell sem assinatura de código; alguns antivírus de terceiros reclamam
  de qualquer `.ps1` que leia o disco.
- A varredura completa lê hash de cada arquivo — num disco cheio ela demora.
- A proteção em tempo real é polling de 3 segundos, não um driver de filtro.

---

## Licença

MIT. Veja [LICENSE](LICENSE).
