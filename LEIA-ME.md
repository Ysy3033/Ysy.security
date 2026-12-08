# Ysy.security v1.4

Interfaces WPF em PowerShell 5.1. Sem instalação, sem dependências.

## Como abrir

| Arquivo | Quando usar |
|---|---|
| **Ysy.ico** | ícone do app |
| **Iniciar Ysy.security.vbs** | **recomendado** — abre sem console nenhum |
| **Criar Atalho.vbs** | cria atalho na área de trabalho apontando para o `.vbs` |
| Iniciar Ysy.security.cmd | compatível, mas o Windows pisca um console por um instante |
| Ysy.Scan.ps1 | verificação sem interface, para o Agendador de Tarefas |

Duplo clique no `.vbs`. Não é preciso clicar em "Executar com PowerShell".

## Novidades da v1.4

### O selo do aviso

Saiu a bolinha com arco girando. Entrou um **escudo** de traço 1,25 no lugar:

- 30px, mesma cor da gravidade, halo radial respirando atrás.
- Dentro do escudo, um **visto** quando está limpo e uma **exclamação** quando tem ameaça.
- Ao aparecer: o contorno do escudo **se desenha** em 640ms, o véu de cor sobe até 960ms, o glifo entra em 430ms crescendo de 0,72 para 1.

### O motor de veredito (`Ysy.Detect.ps1`)

O detector antigo marcava pelo primeiro padrão que encontrava. Por isso acusava
`IEX` num script de teste, `Invoke-WebRequest` num instalador e entropia alta num
DLL empacotado — tudo como "trojan".

Agora **nada decide sozinho**. Cada sinal soma pontos, cada contexto desconta, e o
corte é por faixa:

| Faixa | Pontos | Leitura |
|---|---|---|
| seguro | 0 a 24 | ruído |
| baixo | 25 a 44 | olhe se quiser |
| médio | 45 a 64 | suspeito |
| alto | 65 a 84 | provável ameaça |
| crítico | 85+ | ameaça |

**O que soma**

| Sinal | Peso |
|---|---|
| shell remoto (mimikatz, meterpreter, reverse shell) | +70 |
| nota de resgate | +70 |
| desliga defesas (AMSI, Defender, sombras) | +60 |
| base64 que vira execução | +34 |
| injeta em outro processo | +30 |
| baixa da rede **e** executa o que baixou | +30 |
| hook de teclado | +28 |
| nome imita documento (`foto.jpg.exe`) | +22 |
| minerador | +20 |
| persistência (schtasks, Run, serviço) | +20 |
| blob base64 gigante | +20 |
| entropia ≥ 7,5 num binário | +14 |
| execução dinâmica (`IEX`) | +12 |
| binário sem assinatura digital | +12 |
| download pela rede | +8 |

**O que desconta**

| Contexto | Peso |
|---|---|
| assinatura digital válida | −40 |
| está em `Program Files` / `Windows` / `ProgramData\Microsoft` | −25 |
| está em `node_modules`, `.git`, `venv`, `site-packages`… | −20 |
| instala pacote (`Expand-Archive`, `winget`, `npm i`, `pip install`) | −18 |
| usa `Add-Type -AssemblyName`, `Set-StrictMode` | −12 |
| tem bloco de ajuda (`.SYNOPSIS`, `<# #>`) | −10 |

**Três travas contra falso positivo**

1. **Um sinal só não passa de médio.** Se a pontuação chegasse a alto com um único
   sinal — e não for shell nem ransomware — volta para médio.
2. **Instalador de verdade não é dropper.** Se o arquivo baixa, executa e ainda
   instala pacote por `https`, o bônus de "baixa e executa" cai de 30 para 10.
3. **Um antivírus não é um vírus.** Arquivo com quatro ou mais tabelas de regra
   (`Rx = '...'`) é o próprio scanner e passa direto.

**Resultado medido nesta máquina** — mesma varredura, mesmo disco:

| Versão | Arquivos | Ameaças |
|---|---|---|
| v1.3 (padrão isolado) | 12.110 | 9 |
| v1.4 (pontuação) | 12.124 | 1 |

O único achado restante é uma cópia antiga do próprio Ysy guardada em `%TEMP%`,
com as regras escritas em formato antigo — essa continua sendo sinalizada.

**Motivo no aviso.** Cada achado agora carrega a pontuação e os sinais que a
formaram (`score 80 — exec_chain (+30) · download (+8) · iex (+12) · baixa e executa (+30)`).
O texto do cartão é cortado em 104 caracteres; o raciocínio completo fica em
`logs\ysy.log`.

**O mesmo motor nos três lugares.** `Ysy.Security.ps1` (varredura), a proteção em
tempo real e `Ysy.Scan.ps1` carregam `Ysy.Detect.ps1`. Uma regra só, num lugar só.
Se o arquivo sumir, o app avisa em vez de varrer com regra velha.

## Avisos no estilo do painel

Cartão preto `#0A0A0A`, fio de 1px `#1F1F1F`, canto 15, largura 378, brilho de 1px
no topo. A cor da gravidade nunca pinta o cartão — aparece só no escudo, na marca
de 2×8 antes do rótulo, no fio de progresso e na linha de varredura.

| Gravidade | Cor | Rótulo |
|---|---|---|
| Crítico | `#FF4D4D` | AMEAÇA CRÍTICA |
| Alto | `#FF9F43` | RISCO ALTO |
| Médio | `#FFD166` | SUSPEITO |
| Baixo | `#A8A8A8` | ATENÇÃO |
| Seguro | `#4ADE80` | SEGURO |

Tipografia em três degraus: rótulo 9px, arquivo 13px branco, detalhe 11px `#8C8C8C`,
horário 9px `#454545`.

**Entrada** — desliza 26px da direita com `QuinticEase` em 480ms, cresce de 0,965
para 1 a partir do canto inferior direito em 520ms, aparece em 190ms, uma linha de
varredura atravessa o topo em 900ms, e o escudo se desenha.
**Saída** — desliza mais 16px, apaga em 220ms, a pilha se reacomoda em 420ms.
**Hover** — sobe 3px, a borda acende para `#3A3A3A`.
**Clique** em qualquer ponto dispensa na hora.

Até 4 cartões empilhados, 9px de respiro. Máximo de 6 avisos por verificação; o
excedente sai consolidado em um só. O aviso final usa o mesmo cartão: severidade
máxima e contagem de arquivos.

## Abertura

- Tela de boot com halo, dois anéis, barra de progresso, contador e log que escreve
  linha por linha com o que está sendo checado (assinaturas, alvos, quarentena, Defender).
- Fases escritas: `inicializando` → `carregando assinaturas` → `verificando ambiente` → `pronto`.
- Ao terminar, o painel entra em cascata: navegação, orbe e os três cartões com fade
  e deslocamento escalonados.
- O `.vbs` roda pelo `wscript.exe`, sem console; o `.ps1` também esconde a própria
  janela no primeiro comando.

## Detecção

- Hash SHA256 contra `signatures.json` — esse decide sozinho e vai para a quarentena.
- Extensão dupla (`foto.jpg.exe`).
- Pontuação de comportamento lida do conteúdo do script (o motor acima).
- Entropia de binário: acima de 7,2 consulta a assinatura digital; acima de 7,5
  soma o sinal de empacotado.
- Processos rodando de `Temp` ou `Downloads` passam pelo mesmo veredito.
- Varredura com pilha, sem estourar em pasta grande e sem repetir pasta aninhada.
- `allow_paths` em `signatures.json` aceita curingas (`C:\Meu Projeto\*`) para
  silenciar uma pasta que você conhece.

## Extras

- `Esc` minimiza a janela.
- A linha do Defender é buscada em segundo plano — não trava a abertura.
- Falha ao iniciar uma verificação vai para `logs\ysy.log` em vez de sumir calada.
- Erro fatal vai para `err.log` em vez de a janela fechar sem explicação.

## Pastas

- `quarantine\` — arquivos movidos (`.q`) e o JSON com o caminho original.
- `logs\ysy.log` — histórico de verificações, achados e pontuação de cada um.
