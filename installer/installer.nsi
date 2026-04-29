; DCrypt Installer Script
; Build: makensis installer\installer.nsi

!define APP_NAME     "dcrypt"
!define APP_VERSION  "1.0.0"
!define INSTALL_DIR  "$PROGRAMFILES64\dcrypt"
!define PUBLISHER    "dcrypt"

Name "${APP_NAME} ${APP_VERSION}"
OutFile "..\dcrypt-${APP_VERSION}-setup.exe"
InstallDir "${INSTALL_DIR}"
InstallDirRegKey HKLM "Software\dcrypt" "InstallDir"
RequestExecutionLevel admin

SetCompressor /SOLID lzma

; Pages
Page directory
Page instfiles
UninstPage uninstConfirm
UninstPage instfiles

;──────────────────────────────
; INSTALLATION
;──────────────────────────────
Section "Main" SEC_MAIN
    SetOutPath "${INSTALL_DIR}"

    File "..\target\x86_64-pc-windows-msvc\release\dencrypt.exe"
    File "..\target\x86_64-pc-windows-msvc\release\ddecrypt.exe"

    WriteUninstaller "${INSTALL_DIR}\uninstall.exe"

    ; Add to "Programs and Features"
    WriteRegStr   HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\dcrypt" \
                  "DisplayName"     "dcrypt ${APP_VERSION}"
    WriteRegStr   HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\dcrypt" \
                  "UninstallString" "${INSTALL_DIR}\uninstall.exe"
    WriteRegStr   HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\dcrypt" \
                  "DisplayVersion"  "${APP_VERSION}"
    WriteRegStr   HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\dcrypt" \
                  "Publisher"       "${PUBLISHER}"
    WriteRegStr   HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\dcrypt" \
                  "DisplayIcon"     "${INSTALL_DIR}\dencrypt.exe"

    ; Add install dir to system PATH
    ReadRegStr $0 HKLM "SYSTEM\CurrentControlSet\Control\Session Manager\Environment" "Path"
    ${StrContains} $1 "${INSTALL_DIR}" $0
    StrCmp $1 "" 0 PathAlreadySet
        WriteRegExpandStr HKLM \
            "SYSTEM\CurrentControlSet\Control\Session Manager\Environment" \
            "Path" "$0;${INSTALL_DIR}"
        SendMessage ${HWND_BROADCAST} ${WM_SETTINGCHANGE} 0 "STR:Environment" /TIMEOUT=5000
    PathAlreadySet:
SectionEnd

;──────────────────────────────
; UNINSTALL
;──────────────────────────────
Section "Uninstall"
    Delete "${INSTALL_DIR}\dencrypt.exe"
    Delete "${INSTALL_DIR}\ddecrypt.exe"
    Delete "${INSTALL_DIR}\uninstall.exe"
    RMDir  "${INSTALL_DIR}"

    ; Remove from PATH
    ReadRegStr $0 HKLM "SYSTEM\CurrentControlSet\Control\Session Manager\Environment" "Path"
    ${StrRep} $1 $0 ";${INSTALL_DIR}" ""
    WriteRegExpandStr HKLM \
        "SYSTEM\CurrentControlSet\Control\Session Manager\Environment" \
        "Path" "$1"

    DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\dcrypt"
    DeleteRegKey HKLM "Software\dcrypt"

    SendMessage ${HWND_BROADCAST} ${WM_SETTINGCHANGE} 0 "STR:Environment" /TIMEOUT=5000
SectionEnd
