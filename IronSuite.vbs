Option Explicit
Dim shell, fs, folder, java, jar, q
Set shell = CreateObject("WScript.Shell")
Set fs = CreateObject("Scripting.FileSystemObject")
folder = fs.GetParentFolderName(WScript.ScriptFullName)
shell.CurrentDirectory = folder
java = folder & "\tools\jdk-17.0.2\bin\javaw.exe"
jar = folder & "\target\ironsuite-2.1.0.jar"
q = Chr(34)
If fs.FileExists(java) And fs.FileExists(jar) Then
  shell.Run q & java & q & " -Xmx2g -jar " & q & jar & q, 1, False
Else
  shell.Run q & folder & "\launch_debug.bat" & q, 1, False
End If
