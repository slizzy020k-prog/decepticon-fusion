Unicode true
!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "nsDialogs.nsh"
!include "WinMessages.nsh"

!ifndef PACKAGE_DIR
    !error "PACKAGE_DIR is required"
!endif
!ifndef OUTPUT_DIR
    !error "OUTPUT_DIR is required"
!endif
!ifndef APP_VERSION
    !error "APP_VERSION is required"
!endif

!define APP_NAME "Decepticon Fusion"
!define APP_REG_KEY "Software\DecepticonFusion"
!define UNINSTALL_REG_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\DecepticonFusion"

Name "${APP_NAME} ${APP_VERSION}"
OutFile "${OUTPUT_DIR}\DecepticonFusion-${APP_VERSION}-windows-x64-setup.exe"
InstallDir "$LOCALAPPDATA\Programs\Decepticon Fusion"
InstallDirRegKey HKCU "${APP_REG_KEY}" "InstallDir"
RequestExecutionLevel user
SetCompressor /SOLID zlib
ShowInstDetails show
ShowUnInstDetails show

!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_RUN "$INSTDIR\DecepticonFusion.exe"
!define MUI_FINISHPAGE_RUN_PARAMETERS '--workspace $\"$WorkspaceDir$\"'
!define MUI_FINISHPAGE_RUN_TEXT "Start Decepticon Fusion"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "${PACKAGE_DIR}\LICENSE.txt"
!insertmacro MUI_PAGE_COMPONENTS
Page custom CompatibilityPageCreate
!insertmacro MUI_PAGE_DIRECTORY
Page custom WorkspacePageCreate WorkspacePageLeave
Page custom ProvidersPageCreate
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

Var WorkspaceDir
Var WorkspaceInput
Var HardwareMemo
Var OllamaButton
Var LMStudioButton

Function .onInit
    ReadRegStr $WorkspaceDir HKCU "${APP_REG_KEY}" "Workspace"
    StrCmp $WorkspaceDir "" 0 +2
    StrCpy $WorkspaceDir "$LOCALAPPDATA\DecepticonFusion"
FunctionEnd

Function CompatibilityPageCreate
    nsDialogs::Create 1018
    Pop $0
    StrCmp $0 error compatibility_page_create_error compatibility_page_create_ok
compatibility_page_create_error:
    Abort
compatibility_page_create_ok:

    ${NSD_CreateLabel} 0 0 100% 27u "Target: Windows 11 x64, 16 GiB RAM, RTX 3050. Compare with the inventory below. Setup can continue on other hardware; this does not certify compatibility or change drivers."
    Pop $0

    nsExec::ExecToStack /TIMEOUT=15000 '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -Command "Get-CimInstance Win32_OperatingSystem | Select-Object -First 1 Caption, OSArchitecture, BuildNumber, TotalVisibleMemorySize | Format-List | Out-String; Get-CimInstance Win32_Processor | Select-Object -First 1 Name, NumberOfCores, NumberOfLogicalProcessors | Format-List | Out-String; Get-CimInstance Win32_VideoController | Select-Object Name, AdapterRAM | Format-Table -AutoSize | Out-String; if (Get-Command nvidia-smi.exe -ErrorAction SilentlyContinue) { nvidia-smi.exe --query-gpu=name,memory.total --format=csv,noheader,nounits }"'
    Pop $0
    Pop $1
    StrCmp $0 "0" compatibility_inventory_ok
    StrCpy $1 "Automatic inventory is unavailable. Setup can continue. Run COLLECT_DIAGNOSTICS.ps1 after installation for a report."
compatibility_inventory_ok:

    ${NSD_CreateText} 0 32u 100% 68u "$1"
    Pop $HardwareMemo
    SendMessage $HardwareMemo ${EM_SETREADONLY} 1 0
    nsDialogs::Show
FunctionEnd

Function WorkspacePageCreate
    nsDialogs::Create 1018
    Pop $0
    StrCmp $0 error workspace_page_create_error workspace_page_create_ok
workspace_page_create_error:
    Abort
workspace_page_create_ok:

    ${NSD_CreateLabel} 0 0 100% 22u "Choose where Fusion keeps its local databases, knowledge base, evidence, and backups. This folder is separate from the application and is preserved when Fusion is uninstalled."
    Pop $0
    ${NSD_CreateLabel} 0 27u 100% 12u "Workspace folder:"
    Pop $0
    ${NSD_CreateText} 0 42u 100% 14u "$WorkspaceDir"
    Pop $WorkspaceInput
    nsDialogs::Show
FunctionEnd

Function WorkspacePageLeave
    ${NSD_GetText} $WorkspaceInput $WorkspaceDir
    StrCmp $WorkspaceDir "" invalid_workspace
    GetFullPathName $WorkspaceDir "$WorkspaceDir"

    StrCpy $R0 "$INSTDIR\"
    StrCpy $R1 "$WorkspaceDir\"
    System::Call 'shlwapi::PathIsPrefixW(w "$R0", w "$R1") i .r2'
    System::Call 'shlwapi::PathIsPrefixW(w "$R1", w "$R0") i .r3'
    ${If} $R2 != 0
    ${OrIf} $R3 != 0
        MessageBox MB_ICONSTOP|MB_OK "The application and workspace folders must not overlap. Choose a separate workspace folder so uninstall cannot remove your data."
        Abort
    ${EndIf}
    Return

invalid_workspace:
    MessageBox MB_ICONSTOP|MB_OK "Enter a workspace folder before continuing."
    Abort
FunctionEnd

Function ProvidersPageCreate
    nsDialogs::Create 1018
    Pop $0
    StrCmp $0 error providers_page_create_error providers_page_create_ok
providers_page_create_error:
    Abort
providers_page_create_ok:

    ${NSD_CreateLabel} 0 0 100% 34u "Local model providers are optional. Fusion does not download, select, or modify model weights. Install a provider yourself, then assign an installed model from the AI Models page."
    Pop $0
    ${NSD_CreateButton} 0 43u 47% 16u "Open Ollama for Windows"
    Pop $OllamaButton
    ${NSD_OnClick} $OllamaButton OpenOllamaDownload
    ${NSD_CreateButton} 51% 43u 49% 16u "Open LM Studio downloads"
    Pop $LMStudioButton
    ${NSD_OnClick} $LMStudioButton OpenLMStudioDownload
    ${NSD_CreateLabel} 0 68u 100% 25u "Ollama: https://ollama.com/download/windows$\r$\nLM Studio: https://lmstudio.ai/download"
    Pop $0
    nsDialogs::Show
FunctionEnd

Function OpenOllamaDownload
    ExecShell "open" "https://ollama.com/download/windows"
FunctionEnd

Function OpenLMStudioDownload
    ExecShell "open" "https://lmstudio.ai/download"
FunctionEnd

Section "Decepticon Fusion" SEC_MAIN
    SectionIn RO
    CreateDirectory "$INSTDIR"
    SetOutPath "$INSTDIR"
    File /r "${PACKAGE_DIR}\*"
    CreateDirectory "$WorkspaceDir"
    WriteUninstaller "$INSTDIR\Uninstall.exe"

    CreateDirectory "$SMPROGRAMS\Decepticon Fusion"
    CreateShortCut "$SMPROGRAMS\Decepticon Fusion\Decepticon Fusion.lnk" "$INSTDIR\DecepticonFusion.exe" '--workspace "$WorkspaceDir"' "$INSTDIR\DecepticonFusion.exe"

    WriteRegStr HKCU "${APP_REG_KEY}" "InstallDir" "$INSTDIR"
    WriteRegStr HKCU "${APP_REG_KEY}" "Workspace" "$WorkspaceDir"
    WriteRegStr HKCU "${UNINSTALL_REG_KEY}" "DisplayName" "Decepticon Fusion"
    WriteRegStr HKCU "${UNINSTALL_REG_KEY}" "DisplayVersion" "${APP_VERSION}"
    WriteRegStr HKCU "${UNINSTALL_REG_KEY}" "Publisher" "BitterSecurity"
    WriteRegStr HKCU "${UNINSTALL_REG_KEY}" "InstallLocation" "$INSTDIR"
    WriteRegStr HKCU "${UNINSTALL_REG_KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
    WriteRegStr HKCU "${UNINSTALL_REG_KEY}" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
    WriteRegDWORD HKCU "${UNINSTALL_REG_KEY}" "NoModify" 1
    WriteRegDWORD HKCU "${UNINSTALL_REG_KEY}" "NoRepair" 1
SectionEnd

Section /o "Create a desktop shortcut" SEC_DESKTOP
    CreateShortCut "$DESKTOP\Decepticon Fusion.lnk" "$INSTDIR\DecepticonFusion.exe" '--workspace "$WorkspaceDir"' "$INSTDIR\DecepticonFusion.exe"
SectionEnd

Section "Uninstall"
    ReadRegStr $0 HKCU "${APP_REG_KEY}" "Workspace"
    GetFullPathName $0 "$0"
    StrCpy $R0 "$INSTDIR\"
    StrCpy $R1 "$0\"
    System::Call 'shlwapi::PathIsPrefixW(w "$R0", w "$R1") i .r2'
    System::Call 'shlwapi::PathIsPrefixW(w "$R1", w "$R0") i .r3'
    ${If} $R2 != 0
    ${OrIf} $R3 != 0
        MessageBox MB_ICONSTOP|MB_OK "The saved workspace overlaps the application folder. Move or back up the workspace before uninstalling. Fusion data was not removed."
        Abort
    ${EndIf}

    Delete "$SMPROGRAMS\Decepticon Fusion\Decepticon Fusion.lnk"
    RMDir "$SMPROGRAMS\Decepticon Fusion"
    Delete "$DESKTOP\Decepticon Fusion.lnk"
    DeleteRegKey HKCU "${UNINSTALL_REG_KEY}"
    DeleteRegKey HKCU "${APP_REG_KEY}"
    RMDir /r "$INSTDIR"
SectionEnd
