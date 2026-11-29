"""Windows Hello (empreinte, visage ou PIN Windows). JARVIS ne voit JAMAIS l'empreinte : seulement verifie / refuse."""
import abc


class OwnerVerifier(abc.ABC):
    last_error: str = ""

    @abc.abstractmethod
    def available(self) -> bool: ...

    @abc.abstractmethod
    def verify(self, reason: str) -> bool: ...


_PS_TEMPLATE = r"""
$ErrorActionPreference = 'Stop'
try {
    Add-Type -AssemblyName System.Runtime.WindowsRuntime
    $null = [Windows.Security.Credentials.UI.UserConsentVerifier, Windows.Security.Credentials.UI, ContentType = WindowsRuntime]
    $asTask = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
        $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and
        $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]
    function Wait-Op($op, $type) {
        $t = $asTask.MakeGenericMethod($type).Invoke($null, @($op)); $t.Wait() | Out-Null; return $t.Result
    }
    $mode = '__MODE__'
    if ($mode -eq 'check') {
        $r = Wait-Op ([Windows.Security.Credentials.UI.UserConsentVerifier]::CheckAvailabilityAsync()) ([Windows.Security.Credentials.UI.UserConsentVerifierAvailability])
    } else {
        $r = Wait-Op ([Windows.Security.Credentials.UI.UserConsentVerifier]::RequestVerificationAsync('__REASON__')) ([Windows.Security.Credentials.UI.UserConsentVerificationResult])
    }
    Write-Output ('RESULT=' + $r)
} catch { Write-Output ('RESULT=ERROR ' + $_.Exception.Message) }
"""


def _default_runner(script: str, timeout: int) -> str:
    import base64
    import subprocess
    import sys
    enc = base64.b64encode(script.encode("utf-16-le")).decode()
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0
    p = subprocess.run(
        ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", enc],
        capture_output=True, text=True, timeout=timeout, creationflags=flags)
    return p.stdout


class WindowsHelloVerifier(OwnerVerifier):
    """Windows Hello via PowerShell (methode VALIDEE sur le PC du proprietaire : Available / Verified).
    Seul le mot 'Verified' ouvre l'acces ; tout le reste (erreur, annulation, delai) = refus."""

    def __init__(self, runner=_default_runner, timeout: int = 90):
        self._run, self._timeout = runner, timeout

    @staticmethod
    def _clean(reason: str) -> str:
        return "".join(c for c in reason if c.isalnum() or c in " :.-")[:80] or "JARVIS"

    def _call(self, mode: str, reason: str = "JARVIS") -> str:
        script = _PS_TEMPLATE.replace("__MODE__", mode).replace("__REASON__", self._clean(reason))
        try:
            out = self._run(script, self._timeout)
        except Exception as e:  # noqa: BLE001  (delai depasse, powershell absent...)
            self.last_error = f"{type(e).__name__}: {e}"
            return ""
        for line in reversed(out.splitlines()):
            if line.startswith("RESULT="):
                return line[len("RESULT="):].strip()
        self.last_error = "Reponse inattendue de PowerShell."
        return ""

    def available(self) -> bool:
        res = self._call("check")
        if res != "Available":
            self.last_error = self.last_error or res
        return res == "Available"

    def verify(self, reason: str) -> bool:
        res = self._call("verify", reason)
        if res != "Verified":
            self.last_error = self.last_error or res
        return res == "Verified"


class FakeVerifier(OwnerVerifier):
    def __init__(self, result: bool = True):
        self.result = result

    def available(self) -> bool:
        return True

    def verify(self, reason: str) -> bool:
        return self.result
