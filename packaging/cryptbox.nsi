; CryptBox Windows Installer (NSIS)
!include "MUI2.nsh"

Name "CryptBox"
OutFile "${OUT_EXE}"
InstallDir "$LOCALAPPDATA\Programs\CryptBox"
InstallDirRegKey HKCU "Software\CryptBox" "InstallDir"
RequestExecutionLevel user
SetCompressor /SOLID lzma

!define MUI_ICON "..\packaging\cryptbox.ico"
!define MUI_UNICON "..\packaging\cryptbox.ico"
!define MUI_ABORTWARNING

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_RUN "$INSTDIR\cryptbox.exe"
!define MUI_FINISHPAGE_RUN_PARAMETERS "gui"
!define MUI_FINISHPAGE_RUN_TEXT "Launch CryptBox"
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

Section "CryptBox (Required)" SecMain
    SectionIn RO
    SetOutPath "$INSTDIR"

    ; Stop any running CryptBox tray/daemon/GUI process before overwriting binaries
    nsExec::Exec 'cmd.exe /C taskkill /F /IM cryptbox.exe >nul 2>&1'
    Sleep 500

    File "${STAGE_DIR}\cryptbox.exe"
    File "${STAGE_DIR}\rclone.exe"
    File "${STAGE_DIR}\cryptbox.ico"
    File "${STAGE_DIR}\README.md"

    ; Store installation path
    WriteRegStr HKCU "Software\CryptBox" "InstallDir" "$INSTDIR"

    ; Uninstaller metadata (Add/Remove Programs)
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\CryptBox" "DisplayName" "CryptBox — Encrypted Cloud Pool"
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\CryptBox" "DisplayIcon" "$INSTDIR\cryptbox.ico"
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\CryptBox" "DisplayVersion" "${APP_VERSION}"
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\CryptBox" "Publisher" "CryptBox"
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\CryptBox" "UninstallString" "$INSTDIR\Uninstall.exe"
    WriteUninstaller "$INSTDIR\Uninstall.exe"

    ; Start Menu shortcuts
    CreateDirectory "$SMPROGRAMS\CryptBox"
    CreateShortCut "$SMPROGRAMS\CryptBox\CryptBox.lnk" "$INSTDIR\cryptbox.exe" "gui" "$INSTDIR\cryptbox.ico"
    CreateShortCut "$SMPROGRAMS\CryptBox\CryptBox Tray.lnk" "$INSTDIR\cryptbox.exe" "tray" "$INSTDIR\cryptbox.ico"
    CreateShortCut "$SMPROGRAMS\CryptBox\Uninstall CryptBox.lnk" "$INSTDIR\Uninstall.exe"

    ; Desktop shortcut
    CreateShortCut "$DESKTOP\CryptBox.lnk" "$INSTDIR\cryptbox.exe" "gui" "$INSTDIR\cryptbox.ico"

    ; Autostart tray indicator on user logon
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "CryptBoxTray" '"$INSTDIR\cryptbox.exe" tray'

    ; Windows Explorer per-user right-click context menu integration
    WriteRegStr HKCU "Software\Classes\Directory\Background\shell\CryptBoxSync" "" "Sync with CryptBox"
    WriteRegStr HKCU "Software\Classes\Directory\Background\shell\CryptBoxSync" "Icon" "$INSTDIR\cryptbox.ico"
    WriteRegStr HKCU "Software\Classes\Directory\Background\shell\CryptBoxSync\command" "" '"$INSTDIR\cryptbox.exe" sync'
    WriteRegStr HKCU "Software\Classes\Directory\shell\CryptBoxSync" "" "Sync with CryptBox"
    WriteRegStr HKCU "Software\Classes\Directory\shell\CryptBoxSync" "Icon" "$INSTDIR\cryptbox.ico"
    WriteRegStr HKCU "Software\Classes\Directory\shell\CryptBoxSync\command" "" '"$INSTDIR\cryptbox.exe" sync'
    WriteRegStr HKCU "Software\Classes\*\shell\CryptBoxOpen" "" "Open CryptBox"
    WriteRegStr HKCU "Software\Classes\*\shell\CryptBoxOpen" "Icon" "$INSTDIR\cryptbox.ico"
    WriteRegStr HKCU "Software\Classes\*\shell\CryptBoxOpen\command" "" '"$INSTDIR\cryptbox.exe" gui'
    WriteRegStr HKCU "Software\Classes\*\shell\CryptBoxShare" "" "Share with CryptBox"
    WriteRegStr HKCU "Software\Classes\*\shell\CryptBoxShare" "Icon" "$INSTDIR\cryptbox.ico"
    WriteRegStr HKCU "Software\Classes\*\shell\CryptBoxShare\command" "" '"$INSTDIR\cryptbox.exe" gui --share "%1"'
    WriteRegStr HKCU "Software\Classes\Directory\shell\CryptBoxShare" "" "Share with CryptBox"
    WriteRegStr HKCU "Software\Classes\Directory\shell\CryptBoxShare" "Icon" "$INSTDIR\cryptbox.ico"
    WriteRegStr HKCU "Software\Classes\Directory\shell\CryptBoxShare\command" "" '"$INSTDIR\cryptbox.exe" gui --share "%1"'
SectionEnd

Section "Uninstall"
    ; Stop any running CryptBox tray/daemon/GUI process before deleting files
    nsExec::Exec 'cmd.exe /C taskkill /F /IM cryptbox.exe >nul 2>&1'
    Sleep 500

    DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "CryptBoxTray"
    DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "CryptBoxDaemon"
    DeleteRegKey HKCU "Software\Classes\Directory\Background\shell\CryptBoxSync"
    DeleteRegKey HKCU "Software\Classes\Directory\shell\CryptBoxSync"
    DeleteRegKey HKCU "Software\Classes\*\shell\CryptBoxOpen"
    DeleteRegKey HKCU "Software\Classes\*\shell\CryptBoxShare"
    DeleteRegKey HKCU "Software\Classes\Directory\shell\CryptBoxShare"
    DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\CryptBox"
    DeleteRegKey HKCU "Software\CryptBox"

    Delete "$DESKTOP\CryptBox.lnk"
    RMDir /r "$SMPROGRAMS\CryptBox"

    Delete "$INSTDIR\cryptbox.exe"
    Delete "$INSTDIR\rclone.exe"
    Delete "$INSTDIR\cryptbox.ico"
    Delete "$INSTDIR\README.md"
    Delete "$INSTDIR\Uninstall.exe"
    RMDir "$INSTDIR"
SectionEnd
