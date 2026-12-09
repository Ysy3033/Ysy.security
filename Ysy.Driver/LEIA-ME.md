# Ysy.Driver

Minifiltro de execução: intercepta abertura de arquivos com `FILE_EXECUTE`, consulta o
`Ysy.FilterClient.ps1` pela porta `\YsyScanPort` e nega quando a resposta é `B`.
Sem cliente conectado, o filtro não interfere em nada.

| Arquivo | O que é |
|---|---|
| `YsyFilter.c` | o driver (minifiltro com porta de comunicação) |
| `Ysy.FilterClient.ps1` | cliente: recebe o caminho, roda o motor de veredito, responde |
| `install-driver.ps1` | copia o `.sys`, cria o serviço e registra a instância |

## Compilar (uma vez)

O WDK de kernel não está instalado nesta máquina.

1. Instale o **WDK** pelo Visual Studio Installer (ou `winget install Microsoft.WindowsWDK`).
2. Abra o Visual Studio → **Create a project** → `Empty WDM Driver` (Kernel Mode Driver).
3. Adicione `YsyFilter.c` ao projeto.
4. Project Properties → Linker → Input → Additional Dependencies:
   `FltMgr.lib;BufferOverflowK.lib;ntstrsafe.lib;ntoskrnl.lib`
5. Configure **x64 / Release** e compile. O `.sys` sai em `x64\Release\YsyFilter.sys`.

## Carregar

O driver não é assinado. Esta máquina já está com o Secure Boot desligado, o que ajuda,
mas ainda é preciso habilitar o modo de teste:

```powershell
bcdedit /set testsigning on
bcdedit /set nointegritychecks on
# reinicie
```

Depois:

```powershell
.\install-driver.ps1 -SysPath .\x64\Release\YsyFilter.sys -Load
```

Para rodar o cliente (em outra janela, como administrador):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\Ysy.FilterClient.ps1
```

## Desinstalar

```powershell
fltmc unload YsyFilter
sc.exe delete YsyFilter
Remove-Item "$env:SystemRoot\System32\drivers\YsyFilter.sys" -Force
bcdedit /set testsigning off
# reinicie
```

## Limites

- Assinatura de verdade (com certificado EV da Microsoft) é o único jeito de carregar
  com Secure Boot ligado - por isso aqui é modo de teste.
- O cliente usa o mesmo motor de veredito do app; a decisão dele é `A` (permitir) ou
  `B` (bloquear por alto/crítico ou hash conhecido).
- Sem o cliente rodando, a execução não é bloqueada (o driver espera no máximo 2 s).
