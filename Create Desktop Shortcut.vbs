Option Explicit
Dim shell, fs, base, target, dest, link
Set shell = CreateObject("WScript.Shell")
Set fs = CreateObject("Scripting.FileSystemObject")
base = fs.GetParentFolderName(WScript.ScriptFullName)
target = fs.BuildPath(base, "IronSuite.exe")
If Not fs.FileExists(target) And fs.FileExists(fs.BuildPath(base, "dist\Windows\IronSuite\IronSuite.exe")) Then
  base = fs.BuildPath(base, "dist\Windows\IronSuite")
  target = fs.BuildPath(base, "IronSuite.exe")
End If
If Not fs.FileExists(target) Then
  MsgBox "Extract the entire IronSuite ZIP before creating a shortcut.", 48, "IronSuite"
  WScript.Quit 1
End If
dest = fs.BuildPath(shell.SpecialFolders("Desktop"), "IronSuite.lnk")
If fs.FileExists(dest) Then
  If MsgBox("Replace the existing IronSuite desktop shortcut?", 36, "IronSuite") <> 6 Then WScript.Quit 0
End If
On Error Resume Next
Set link = shell.CreateShortcut(dest)
link.TargetPath = target
link.WorkingDirectory = base
link.IconLocation = target & ",0"
link.Description = "Launch IronSuite"
link.Save
If Err.Number <> 0 Or Not fs.FileExists(dest) Then
  MsgBox "Shortcut could not be created. Right-click IronSuite.exe and use Send to > Desktop (create shortcut).", 48, "IronSuite"
  WScript.Quit 1
End If
MsgBox "IronSuite is on your desktop.", 64, "IronSuite"

