/*
    Detects wallet-stealer artefacts: multiple wallet stores plus exfiltration
    language. A single "electrum" hit is normal in legitimate wallet software,
    so the rule requires a cluster of indicators.
*/
rule Crypto_Wallet_Stealer
{
    meta:
        author      = "yara-registry-scanner maintainers"
        description = "Crypto wallet file/keystore harvest indicators with exfiltration language"
        severity    = "high"
        reference   = "https://attack.mitre.org/techniques/T1555/"
        date        = "2026-12-06"
        license     = "MIT"

    strings:
        $wallet_dat  = "wallet.dat" ascii nocase
        $electrum    = "electrum" ascii nocase
        $metamask    = "metamask" ascii nocase
        $exodus      = "exodus" ascii nocase
        $keystore    = "keystore" ascii nocase
        $seed_phrase = "seed phrase" ascii nocase
        $mnemonic    = "mnemonic" ascii nocase
        $private_key = "private key" ascii nocase
        $exfil       = /(upload|exfiltrat|steal|send|post)[^\n]{0,60}(wallet|seed|mnemonic|keystore|private key)/ ascii nocase

    condition:
        filesize < 20MB and
        (
            (2 of ($wallet_dat, $electrum, $metamask, $exodus, $keystore)) or
            ($wallet_dat and $exfil) or
            (($seed_phrase or $mnemonic) and $private_key and $exfil)
        )
}
