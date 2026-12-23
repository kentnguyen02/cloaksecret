# One PowerShell resolver for the two absolute Windows deployment paths used by the elevated
# setup, repair and restart scripts. Defaults are the exact shipped strings; an empty override
# keeps the default, matching the JS resolver in bin\cloak-args.js.

function Get-CloakRuntimeDir {
  if ($env:CLOAK_RUNTIME_DIR) { return $env:CLOAK_RUNTIME_DIR }
  return 'C:\ProgramData\CloakRuntime'
}

function Get-CloakVaultDir {
  if ($env:CLOAK_VAULT_DIR) { return $env:CLOAK_VAULT_DIR }
  return 'C:\ProgramData\Cloak\vault'
}
