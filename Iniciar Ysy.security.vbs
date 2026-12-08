' =====================================================================
'  Ysy.security - launcher principal (sem console)
'  wscript.exe roda sem console: nenhuma janela preta pisca na tela.
'  Acha a própria pasta, então funciona em qualquer unidade ou caminho.
' =====================================================================
Option Explicit

Dim sh, fso, here, ps1
Set sh  = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")

here = fso.GetParentFolderName(WScript.ScriptFullName)
ps1  = fso.BuildPath(here, "Ysy.Security.ps1")

If Not fso.FileExists(ps1) Then
  MsgBox "Ysy.Security.ps1 não encontrado em:" & vbCrLf & vbCrLf & here, 16, "Ysy.security"
  WScript.Quit 1
End If

sh.CurrentDirectory = here

' 0 = janela oculta, False = não espera terminar
sh.Run "powershell.exe -STA -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File """ & ps1 & """", 0, False
