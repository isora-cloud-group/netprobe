; Netprobe Windows Installer (Inno Setup 6)
; Copyright (C) 2026 Sandra Gabriela Puerto Torres
; Licensed under the Apache License, Version 2.0

#ifndef AppVersion
  #define AppVersion "1.8.7"
#endif

#ifndef StagingDir
  #define StagingDir "..\dist\staging"
#endif

[Setup]
AppId={{6F7D8B2A-9C3E-4A51-8E2D-1F4A9C7B5E30}
AppName=Netprobe
AppVersion={#AppVersion}
AppVerName=Netprobe {#AppVersion}
AppPublisher=Isora Cloud Group
AppPublisherURL=https://isora.com.co
AppSupportURL=https://github.com/isora-cloud-group/netprobe
AppUpdatesURL=https://github.com/isora-cloud-group/netprobe/releases
AppCopyright=Copyright (C) 2026 Sandra Gabriela Puerto Torres
LicenseFile=..\LICENSE
DefaultDirName={code:GetDefaultInstallDir}
DisableDirPage=no
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\dist
OutputBaseFilename=Netprobe-Setup
Compression=zip/1
SolidCompression=no
WizardStyle=modern
ChangesEnvironment=yes
CloseApplications=yes
UninstallDisplayName=Netprobe {#AppVersion}
UninstallDisplayIcon={app}\netprobe.ico
SetupIconFile=netprobe.ico
VersionInfoCompany=Isora Cloud Group
VersionInfoProductName=Netprobe
VersionInfoCopyright=Copyright (C) 2026 Sandra Gabriela Puerto Torres

[Messages]
BeveledLabel=Isora Cloud Group
SetupWindowTitle=Netprobe · Isora Cloud Group

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "spanish"; MessagesFile: "compiler:Languages\Spanish.isl"

[Files]
; Official unmodified Python Embeddable runtime (do NOT alter python3xx._pth)
Source: "{#StagingDir}\runtime\*"; DestDir: "{app}\runtime"; Flags: ignoreversion recursesubdirs createallsubdirs
; Exact dependencies resolved from uv.lock
Source: "{#StagingDir}\site-packages\*"; DestDir: "{app}\site-packages"; Flags: ignoreversion recursesubdirs createallsubdirs
; Netprobe application source
Source: "{#StagingDir}\netprobe\*"; DestDir: "{app}\netprobe"; Flags: ignoreversion recursesubdirs createallsubdirs
; Launcher script added to PATH
Source: "{#StagingDir}\bin\netprobe.cmd"; DestDir: "{app}\bin"; Flags: ignoreversion
; Legal and project documentation
Source: "{#StagingDir}\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StagingDir}\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StagingDir}\requirements.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "netprobe.ico"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\Netprobe"; Filename: "{app}\bin\netprobe.cmd"; WorkingDir: "{app}"; IconFilename: "{app}\netprobe.ico"

[UninstallDelete]
; Never delete {app}\data (preserves config.json, .netprobe.key, and logs/)
Type: filesandordirs; Name: "{app}\netprobe\__pycache__"

[Code]
function GetDefaultInstallDir(Param: string): string;
begin
  if IsAdminInstallMode then
    Result := ExpandConstant('{commonpf}\Netprobe')
  else
    Result := ExpandConstant('{localappdata}\Netprobe');
end;

function GetEnvRootKey: Integer;
begin
  if IsAdminInstallMode then
    Result := HKLM
  else
    Result := HKCU;
end;

function GetEnvSubKey: string;
begin
  if IsAdminInstallMode then
    Result := 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
  else
    Result := 'Environment';
end;

function NormalizeDir(const S: string): string;
var
  T: string;
begin
  T := Trim(S);
  while (Length(T) > 3) and (T[Length(T)] = '\') do
    Delete(T, Length(T), 1);
  Result := Lowercase(T);
end;

function UpdatePathValue(const CurrentPath, TargetDir: string; const AddEntry: Boolean): string;
var
  Remaining, Entry, NormTarget, OutPath: string;
  SepPos: Integer;
  Found: Boolean;
begin
  NormTarget := NormalizeDir(TargetDir);
  Remaining := CurrentPath;
  OutPath := '';
  Found := False;

  while Length(Remaining) > 0 do
  begin
    SepPos := Pos(';', Remaining);
    if SepPos > 0 then
    begin
      Entry := Trim(Copy(Remaining, 1, SepPos - 1));
      Delete(Remaining, 1, SepPos);
    end
    else
    begin
      Entry := Trim(Remaining);
      Remaining := '';
    end;

    if Entry = '' then
      Continue;

    if NormalizeDir(Entry) = NormTarget then
    begin
      if AddEntry and (not Found) then
      begin
        if OutPath <> '' then
          OutPath := OutPath + ';';
        OutPath := OutPath + TargetDir;
        Found := True;
      end;
      Continue;
    end;

    if OutPath <> '' then
      OutPath := OutPath + ';';
    OutPath := OutPath + Entry;
  end;

  if AddEntry and (not Found) then
  begin
    if OutPath <> '' then
      OutPath := OutPath + ';';
    OutPath := OutPath + TargetDir;
  end;

  Result := OutPath;
end;

procedure ApplyPathChange(const AddEntry: Boolean);
var
  RootKey: Integer;
  SubKey, BinDir, CurPath, NewPath: string;
begin
  RootKey := GetEnvRootKey;
  SubKey := GetEnvSubKey;
  BinDir := ExpandConstant('{app}\bin');
  CurPath := '';

  if not RegQueryStringValue(RootKey, SubKey, 'Path', CurPath) then
    CurPath := '';

  NewPath := UpdatePathValue(CurPath, BinDir, AddEntry);
  if NewPath <> CurPath then
  begin
    { Use REG_EXPAND_SZ so existing %VAR% entries in PATH remain expandable }
    if not RegWriteExpandStringValue(RootKey, SubKey, 'Path', NewPath) then
      Log('Failed to update PATH registry value.');
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
    ApplyPathChange(True);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
    ApplyPathChange(False);
end;
