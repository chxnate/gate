# Local-only editor adapter. No input injection, foreground requests or modal dialogs.
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
function Deny-EditorAction($reason){[Console]::WriteLine((@{error=$reason}|ConvertTo-Json -Compress));exit 1}
try {
$request=[Console]::In.ReadToEnd() | ConvertFrom-Json
Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class EditorWindow {
 [StructLayout(LayoutKind.Sequential)]public struct Point {public int X,Y;}
 [StructLayout(LayoutKind.Sequential)]public struct Rect {public int L,T,R,B;}
 [DllImport("user32.dll")]public static extern IntPtr GetForegroundWindow();
 [DllImport("user32.dll")]public static extern bool IsWindowEnabled(IntPtr h);
 [DllImport("user32.dll")]public static extern bool ScreenToClient(IntPtr h,ref Point pt);
 [DllImport("user32.dll")]public static extern bool GetClientRect(IntPtr h,out Rect rect);
 [DllImport("user32.dll")]public static extern bool PostMessage(IntPtr h,uint m,IntPtr w,IntPtr l);
 [DllImport("user32.dll")]public static extern IntPtr SetThreadDpiAwarenessContext(IntPtr c);
 [DllImport("user32.dll")]public static extern bool IsIconic(IntPtr h);
 [DllImport("user32.dll")]public static extern uint GetWindowThreadProcessId(IntPtr h,out uint pid);
}
"@
$null=[EditorWindow]::SetThreadDpiAwarenessContext([IntPtr](-4))
$editors=@(Get-Process -Name kdenlive -ErrorAction SilentlyContinue | Where-Object {$_.Path -eq 'C:\Program Files\Kdenlive\bin\kdenlive.exe' -and $_.MainWindowHandle -ne [IntPtr]::Zero})
if($editors.Count -ne 1){Deny-EditorAction 'Open exactly one Kdenlive project locally, then check status.'}
$proc=$editors[0];$h=$proc.MainWindowHandle
$win=[System.Windows.Automation.AutomationElement]::FromHandle($h)
function Get-EditorSession {
 [uint32]$ownerId=0
 $null=[EditorWindow]::GetWindowThreadProcessId($h,[ref]$ownerId)
 if($ownerId -ne $proc.Id -or $win.Current.ClassName -ne 'MainWindow' -or ![EditorWindow]::IsWindowEnabled($h) -or !$win.Current.IsEnabled){Deny-EditorAction 'Editor unavailable or waiting for a dialog.'}
 $title=($win.Current.Name -replace '\s*\*?\s*/ [^/]+ - Kdenlive$','').TrimEnd(' ','*')
 $sha=[Security.Cryptography.SHA256]::Create()
 $text="$($proc.StartTime.Ticks)|$h|$title"
 return [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($text))).Replace('-','').Substring(0,24)
}
$session=Get-EditorSession
$map=@{}
function Add-Controls($area,$buttons){foreach($pair in $buttons.GetEnumerator()){$map[$area+'|'+$pair.Value]=$pair.Key}}
Add-Controls 'projectmonitor.Monitor.QToolBar' @{play='Play';pause='Pause';rewind='Rewind';forward='Forward';mark_in='Set Zone In';mark_out='Set Zone Out'}
Add-Controls 'timeline.QWidget.timelineToolBar' @{insert='Insert Clip Zone in Timeline';overwrite='Overwrite Clip Zone in Timeline';mix='Mix Clips';razor='Razor Tool';select='Selection Tool';ripple='Ripple Tool';spacer='Spacer Tool';slip='Slip Tool'}
Add-Controls 'mainToolBar' @{undo='Undo';redo='Redo'}
Add-Controls 'QStatusBar.statusToolBar' @{fit='Fit Zoom to Project';zoom_in='Zoom In';zoom_out='Zoom Out'}
function Get-EditorState {
 $tree=$win.FindAll([System.Windows.Automation.TreeScope]::Descendants,[System.Windows.Automation.Condition]::TrueCondition)
 $script:buttons=@{};$clips=@();$selected=@();$time=$null;$duration=$null
 foreach($item in $tree){
  $c=$item.Current;$id=$c.AutomationId;$label=$c.Name
  if($id -match 'projectmonitor\.Monitor\.QToolBar\.TimecodeDisplay$'){$time=$item.GetCurrentPropertyValue([System.Windows.Automation.ValuePattern]::ValueProperty)}
  if($id -match 'timelineToolBar\.QToolButton$' -and $label -match ' / (\d\d:\d\d:\d\d[:;,]\d\d)$'){$duration=$Matches[1]}
  if($c.ControlType.ProgrammaticName -eq 'ControlType.TreeItem' -and $id -match 'project_bin\.Bin\.MyTreeView$' -and $label -match '\.(mp4|mov|mkv|avi|webm|m4v|wav|mp3|png|jpg)$'){
   if($clips.Count -lt 60){$clips+=$label}
   if($item.GetCurrentPropertyValue([System.Windows.Automation.SelectionItemPattern]::IsSelectedProperty) -eq $true){$selected+=$label}
  }
  if(!$c.IsEnabled -or $c.IsOffscreen -or $c.ProcessId -ne $proc.Id -or $id -notmatch '\.(projectmonitor\.Monitor\.QToolBar|timeline\.QWidget\.timelineToolBar|mainToolBar|QStatusBar\.statusToolBar)\.QToolButton$'){continue}
  $key=$map[$Matches[1]+'|'+$label]
  if($key){if($buttons.ContainsKey($key)){$buttons[$key]=$null}else{$buttons[$key]=$item}}
 }
 return @{session=(Get-EditorSession);title=$win.Current.Name;minimized=[EditorWindow]::IsIconic($h);timecode=$time;duration=$duration;bin=$clips;selected=$selected;available=@($buttons.Keys|Where-Object {$buttons[$_]}|Sort-Object)}
}
$state=Get-EditorState
if($request.command -eq 'kdenlive_live'){
 if($request.session -cne $session -or $state.session -cne $session){Deny-EditorAction 'Project changed. Refresh kdenlive_status before editing.'}
 $key=$request.action;$button=$buttons[$key]
 if(!$button){Deny-EditorAction 'That toolbar action is unavailable. Check kdenlive_status.'}
 if($key -in 'insert','overwrite' -and $state.selected.Count -ne 1){Deny-EditorAction 'Select one source clip in the Kdenlive project bin.'}
 $box=$button.Current.BoundingRectangle
 $pt=New-Object EditorWindow+Point
 $pt.X=[int]($box.X+$box.Width/2);$pt.Y=[int]($box.Y+$box.Height/2)
 $rect=New-Object EditorWindow+Rect
 $ok=[EditorWindow]::GetClientRect($h,[ref]$rect)
 if([EditorWindow]::IsIconic($h)){$rect.R=[int]$win.Current.BoundingRectangle.Width;$rect.B=[int]$win.Current.BoundingRectangle.Height}
 if($box.Width -lt 8 -or $box.Height -lt 8 -or ![EditorWindow]::ScreenToClient($h,[ref]$pt) -or !$ok -or $pt.X -lt 0 -or $pt.Y -lt 0 -or $pt.X -ge $rect.R -or $pt.Y -ge $rect.B){Deny-EditorAction 'Toolbar is not available in the current layout.'}
 if((Get-EditorSession) -cne $session -or !$button.Current.IsEnabled -or !$button.Current.BoundingRectangle.Equals($box)){Deny-EditorAction 'Layout changed. Check editor status.'}
 $before=[EditorWindow]::GetForegroundWindow()
 $l=[IntPtr](($pt.Y -shl 16) -bor $pt.X)
 if(![EditorWindow]::PostMessage($h,513,[IntPtr]1,$l) -or ![EditorWindow]::PostMessage($h,514,[IntPtr]0,$l)){Deny-EditorAction 'Could not dispatch to Kdenlive. Inspect the timeline before retrying.'}
 $activated=$false
 for($i=0;$i -lt 15;$i++){Start-Sleep -Milliseconds 20;if($before -ne $h -and [EditorWindow]::GetForegroundWindow() -eq $h){$activated=$true}}
 $state=Get-EditorState
 $state.dispatched=$key;$state.editor_activated=$activated
}
[Console]::WriteLine(($state|ConvertTo-Json -Depth 5 -Compress))
}catch{Deny-EditorAction 'Kdenlive controls unavailable. Verify the main window and English toolbar layout.'}
