# One customer-managed key encrypts the fleetd secrets (CA private key, token
# HMAC key, audit checkpoint key) and the database storage. Access to decrypt
# is granted only to the ECS task execution role (see iam.tf).
resource "aws_kms_key" "fleetgate" {
  description             = "${var.name} secrets and database encryption"
  enable_key_rotation     = true
  deletion_window_in_days = 30
}

resource "aws_kms_alias" "fleetgate" {
  name          = "alias/${var.name}"
  target_key_id = aws_kms_key.fleetgate.key_id
}
