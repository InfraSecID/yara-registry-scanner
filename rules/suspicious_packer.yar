/*
    Detects UPX-packed executables by magic bytes and section names.

    Double-checked conditions (magic plus a section name, or two section names)
    avoid matching a README that merely mentions UPX.
*/
rule Suspicious_UPX_Packer
{
    meta:
        author      = "yara-registry-scanner maintainers"
        description = "UPX packer magic bytes and UPX0/UPX1/UPX2 section markers"
        severity    = "medium"
        reference   = "https://upx.github.io/"
        date        = "2026-12-06"
        license     = "MIT"

    strings:
        $upx_magic = { 55 50 58 21 } // "UPX!"
        $upx0      = "UPX0" ascii
        $upx1      = "UPX1" ascii
        $upx2      = "UPX2" ascii

    condition:
        filesize < 200MB and
        (
            ($upx_magic at 0 and 1 of ($upx0, $upx1)) or
            2 of ($upx0, $upx1, $upx2)
        )
}
