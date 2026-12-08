param(
    [string]$ConfigPath = ".\fsprotector.json",
    [string]$PortName = "\FsProtectorPort"
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $ConfigPath)) {
    Write-Error "Файл конфигурации не найден: $ConfigPath"
}

# Читаем сырые байты файла (драйвер сам поддерживает UTF-8 и UTF-16LE с BOM или без)
[byte[]]$payload = [System.IO.File]::ReadAllBytes((Resolve-Path $ConfigPath))

if ($payload.Length -lt 2 -or $payload.Length -gt 65536) {
    Write-Error "Недопустимый размер файла ($($payload.Length) байт). Допустимо от 2 до 65536 байт."
}

$code = @"
using System;
using System.Runtime.InteropServices;

public class FsProtectorClient {
    [DllImport("fltlib.dll", CharSet = CharSet.Unicode)]
    public static extern int FilterConnectCommunicationPort(
        string lpPortName,
        uint dwOptions,
        IntPtr lpContext,
        ushort wSizeOfContext,
        IntPtr lpSecurityAttributes,
        out IntPtr hPort
    );

    [DllImport("fltlib.dll")]
    public static extern int FilterSendMessage(
        IntPtr hPort,
        byte[] lpInBuffer,
        uint dwInBufferSize,
        IntPtr lpOutBuffer,
        uint dwOutBufferSize,
        out uint lpBytesReturned
    );

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool CloseHandle(IntPtr hObject);

    public static void SendConfig(string portName, byte[] data) {
        IntPtr hPort = IntPtr.Zero;
        int hr = FilterConnectCommunicationPort(portName, 0, IntPtr.Zero, 0, IntPtr.Zero, out hPort);
        if (hr != 0) {
            throw new Exception(string.Format("Ошибка подключения к порту {0}. HRESULT: 0x{1:X8}", portName, hr));
        }

        try {
            uint bytesReturned = 0;
            hr = FilterSendMessage(hPort, data, (uint)data.Length, IntPtr.Zero, 0, out bytesReturned);
            if (hr != 0) {
                throw new Exception(string.Format("Ошибка отправки сообщения в драйвер. HRESULT: 0x{0:X8}", hr));
            }
        }
        finally {
            if (hPort != IntPtr.Zero && hPort != new IntPtr(-1)) {
                CloseHandle(hPort);
            }
        }
    }
}
"@

Add-Type -TypeDefinition $code

try {
    [FsProtectorClient]::SendConfig($PortName, $payload)
    Write-Host "[OK] Конфигурация из '$ConfigPath' ($($payload.Length) байт) успешно применена в драйвере." -ForegroundColor Green
}
catch {
    Write-Host "[ОШИБКА] $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}