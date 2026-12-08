' =====================================================================
'  Cria um atalho "Ysy.security" na área de trabalho.
'  O atalho aponta para wscript.exe + o launcher, com o ícone do app.
'  Duplo clique nele nunca abre console.
' =====================================================================
Option Explicit

Dim sh, fso, here, vbs, ico, lnk, exeDir
Set sh  = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")

here = fso.GetParentFolderName(WScript.ScriptFullName)
vbs  = fso.BuildPath(here, "Iniciar Ysy.security.vbs")
ico  = fso.BuildPath(here, "ysy.ico")

If Not fso.FileExists(vbs) Then
  MsgBox "Iniciar Ysy.security.vbs não encontrado em:" & vbCrLf & here, 16, "Ysy.security"
  WScript.Quit 1
End If

exeDir = sh.ExpandEnvironmentStrings("%WINDIR%\System32")
lnk = sh.SpecialFolders("Desktop") & "\Ysy.security.lnk"

Dim s
Set s = sh.CreateShortcut(lnk)
s.TargetPath       = exeDir & "\wscript.exe"
s.Arguments        = """" & vbs & """"
s.WorkingDirectory = here
s.Description      = "Ysy.security - minimal endpoint guard"
s.WindowStyle      = 7
If fso.FileExists(ico) Then s.IconLocation = ico & ",0"
s.Save

MsgBox "Atalho criado na área de trabalho:" & vbCrLf & lnk, 64, "Ysy.security"
