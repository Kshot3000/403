# Talks to 403Service for the test scripts, which load this file first.

function Read-Exactly([IO.Stream]$Stream, [int]$Count) {
    $buffer = New-Object byte[] $Count
    $offset = 0
    while ($offset -lt $Count) {
        $read = $Stream.Read($buffer, $offset, $Count - $offset)
        if ($read -eq 0) { throw "403Ipc closed the connection early" }
        $offset += $read
    }
    , $buffer
}

# One request per connection: little-endian u32 length, then UTF-8 JSON.
function Invoke-403([hashtable]$Request) {
    $pipe = New-Object IO.Pipes.NamedPipeClientStream(".", "403Ipc", [IO.Pipes.PipeDirection]::InOut)
    try {
        $pipe.Connect(5000)
        $body = [Text.Encoding]::UTF8.GetBytes(($Request | ConvertTo-Json -Compress -Depth 6))
        $frame = [BitConverter]::GetBytes([uint32]$body.Length) + $body
        $pipe.Write($frame, 0, $frame.Length)
        $pipe.Flush()
        $length = [BitConverter]::ToUInt32((Read-Exactly $pipe 4), 0)
        [Text.Encoding]::UTF8.GetString((Read-Exactly $pipe $length)) | ConvertFrom-Json
    } finally {
        $pipe.Dispose()
    }
}
