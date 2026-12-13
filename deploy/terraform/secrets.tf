# Secret *containers* only. Terraform deliberately does not generate or set
# the values: anything Terraform creates ends up in its state file. Populate
# them out of band from the offline/bootstrap environment, e.g.
#
#   aws secretsmanager put-secret-value --secret-id fleetgate/ca-key-pem \
#     --secret-string file://ca.key
#
# A stronger design keeps the CA key non-exportable in AWS KMS (asymmetric
# ECC_NIST_P256 key, Sign API) or AWS Private CA instead of a secret; see
# docs/design/identity.md.
locals {
  fleetd_secrets = {
    FLEETGATE_CA_CERT_PEM = "ca-cert-pem"
    FLEETGATE_CA_KEY_PEM  = "ca-key-pem"
    FLEETGATE_TOKEN_KEY   = "token-key"
    FLEETGATE_AUDIT_KEY   = "audit-key"
  }
}

resource "aws_secretsmanager_secret" "fleetd" {
  for_each                = local.fleetd_secrets
  name                    = "${var.name}/${each.value}"
  kms_key_id              = aws_kms_key.fleetgate.arn
  recovery_window_in_days = 30
}
