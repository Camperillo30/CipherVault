; ============================================================
;  CipherVault.iss — instalador de Windows (Inno Setup 6 o 7)
;  Lo compila build.ps1 automáticamente si Inno Setup está instalado:
;    ISCC.exe /DAppVersion=3.1.0 installer\CipherVault.iss
;  Resultado: dist\CipherVault-Setup-<versión>.exe
;
;  - Instala solo para el usuario actual (no pide permisos de administrador).
;  - Crea acceso directo en el menú Inicio y, si el usuario quiere, en el escritorio.
;  - Al desinstalar NO borra la bóveda (%LOCALAPPDATA%\CipherVault): los datos
;    del usuario solo se borran a mano, para que nadie los pierda por error.
; ============================================================

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif

#define AppName "CipherVault"
#define AppPublisher "S.C.A Solutions"
#define AppExe "CipherVault.exe"

[Setup]
; AppId identifica la app para actualizaciones/desinstalación: NO lo cambies nunca.
AppId={{6F1C8E2A-4B7D-4E9A-9C3B-5A2D7E8F1C04}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher={#AppPublisher}
AppSupportURL=mailto:ciphervaultpass@gmail.com
DefaultDirName={localappdata}\Programs\{#AppName}
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
OutputDir=..\dist
OutputBaseFilename=CipherVault-Setup-{#AppVersion}
SetupIconFile=..\Assets\icono.ico
UninstallDisplayIcon={app}\{#AppExe}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
CloseApplications=yes

[Languages]
Name: "spanish"; MessagesFile: "compiler:Languages\Spanish.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "..\dist\{#AppExe}"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\{#AppExe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExe}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#AppExe}"; Description: "{cm:LaunchProgram,{#AppName}}"; Flags: nowait postinstall skipifsilent
; Al actualizar desde la app, vuelve a abrirla (sin permisos de administrador).
Filename: "{app}\{#AppExe}"; Flags: nowait skipifnotsilent runasoriginaluser; Check: DebeReabrir

[Code]
{ Actualización desde la app («Actualizar ahora»). La app ejecuta este instalador con:
    /ESPERAR=pid,pid   procesos de la app que deben terminar antes de reemplazar el .exe
    /REABRIR=1         volver a abrir la app al terminar
  Sin esos parámetros (instalación normal) no cambia nada. }
function AbrirProceso(Acceso: Cardinal; Heredar: BOOL; Pid: Cardinal): THandle;
  external 'OpenProcess@kernel32.dll stdcall';
function EsperarProceso(Proceso: THandle; Ms: Cardinal): Cardinal;
  external 'WaitForSingleObject@kernel32.dll stdcall';
function CerrarProceso(Proceso: THandle): BOOL;
  external 'CloseHandle@kernel32.dll stdcall';

procedure EsperarPid(Texto: String);
var
  Pid: Integer;
  Proceso: THandle;
begin
  Pid := StrToIntDef(Trim(Texto), 0);
  if Pid <= 0 then Exit;
  Proceso := AbrirProceso($00100000, False, Pid);
  if Proceso <> 0 then
  begin
    EsperarProceso(Proceso, 30000);
    CerrarProceso(Proceso);
  end;
end;

function InitializeSetup(): Boolean;
var
  Pids: String;
  Coma: Integer;
begin
  Pids := ExpandConstant('{param:ESPERAR|}');
  while Pids <> '' do
  begin
    Coma := Pos(',', Pids);
    if Coma = 0 then Coma := Length(Pids) + 1;
    EsperarPid(Copy(Pids, 1, Coma - 1));
    Delete(Pids, 1, Coma);
  end;
  Result := True;
end;

function DebeReabrir(): Boolean;
begin
  Result := ExpandConstant('{param:REABRIR|0}') = '1';
end;
