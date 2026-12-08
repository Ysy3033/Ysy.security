# Changelog

## v1.4

**Notificações**

- Selo de escudo no aviso, no lugar do anel girando: contorno que se desenha em 640ms, véu de cor subindo, glifo entrando em 430ms (visto quando limpo, exclamação quando tem ameaça).
- O cartão continua preto `#0A0A0A` com fio de 1px, canto 15, largura 378. A cor da gravidade só aparece no escudo, na marca, no fio de progresso e na linha de varredura.
- Detalhe do achado cortado em 104 caracteres no cartão; o raciocínio completo fica em `logs\ysy.log`.

**Detecção**

- Novo `Ysy.Detect.ps1`: motor de veredito por pontuação, compartilhado pela varredura, pela proteção em tempo real e pelo `Ysy.Scan.ps1`.
- Um sinal isolado não passa de médio; instalador não é dropper; scanner não é ameaça.
- Contexto desconta: assinatura válida, pasta de sistema, pasta de desenvolvimento, pacote instalado, bloco de ajuda.

**Antes**

- A varredura acusava 9 arquivos na mesma máquina. Agora acusa 1, e o restante é uma cópia antiga do próprio Ysy em `%TEMP%`.

**Consertos**

- Hover do aviso: `ColorAnimation` do namespace certo.
- Rotação do arco: `RenderTransformOrigin` em vez de girar em torno do canto.
- Falha ao iniciar uma verificação agora vai para o log em vez de sumir calada.
- Launcher sem console: `.vbs` roda pelo `wscript.exe`, sem piscar janela preta.

## v1.3

- Boot animado com etapas, log linha por linha e entrada do painel em cascata.
- Launcher `.vbs` / `.cmd` sem console.
- Avisos de ameaça estilo painel.

## v1.2

- Primeira interface WPF completa.
