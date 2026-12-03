resource "aws_kms_key" "doc_signing" {
  customer_master_key_spec = "RSA_4096"
  key_usage                = "SIGN_VERIFY"
}
resource "tls_private_key" "bastion" {
  algorithm = "RSA"
}
