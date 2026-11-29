@echo off
chcp 65001 >nul
title Test Windows Hello - JARVIS
powershell -NoProfile -ExecutionPolicy Bypass -Command "Invoke-Expression ((Get-Content -LiteralPath '%~f0' -Encoding UTF8 | Select-Object -Skip 6) -join [Environment]::NewLine)"
pause
exit /b
# ===== TEST WINDOWS HELLO - JARVIS (Phase 1) =====
# Verifie seulement que Windows Hello repond. Aucune empreinte n'est lue ni stockee :
# Windows repond uniquement "verifie" ou "refuse". Rien n'est installe ni modifie.
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Write-Host "=== TEST WINDOWS HELLO ==="
try {
    Add-Type -AssemblyName System.Runtime.WindowsRuntime
    $null = [Windows.Security.Credentials.UI.UserConsentVerifier, Windows.Security.Credentials.UI, ContentType = WindowsRuntime]
    $asTask = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
        $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and
        $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]

    function Wait-Op($op, $type) {
        $t = $asTask.MakeGenericMethod($type).Invoke($null, @($op))
        $t.Wait() | Out-Null
        return $t.Result
    }

    $availability = Wait-Op ([Windows.Security.Credentials.UI.UserConsentVerifier]::CheckAvailabilityAsync()) ([Windows.Security.Credentials.UI.UserConsentVerifierAvailability])
    Write-Host ("Disponibilité de Windows Hello : " + $availability)
    if ($availability -ne 'Available') {
        Write-Host "RÉSULTAT : Windows Hello n'est pas utilisable ($availability)."
    } else {
        Write-Host "Une fenêtre Windows va s'ouvrir : posez votre doigt sur le lecteur."
        Write-Host "(Si rien n'apparaît, regardez dans la barre des tâches : elle peut être derrière.)"
        $result = Wait-Op ([Windows.Security.Credentials.UI.UserConsentVerifier]::RequestVerificationAsync("JARVIS : test d'identité")) ([Windows.Security.Credentials.UI.UserConsentVerificationResult])
        Write-Host ("RÉSULTAT : " + $result)
    }
} catch {
    Write-Host ("ERREUR : " + $_.Exception.Message)
}
Write-Host ""
Write-Host "Copiez les lignes ci-dessus et collez-les dans la conversation."
