output "admin_api_dns" {
  description = "Operator API load balancer DNS name (point your admin hostname here)."
  value       = aws_lb.admin.dns_name
}

output "device_endpoint_dns" {
  description = "Device mTLS endpoint (port 443, TCP passthrough to fleetd)."
  value       = aws_lb.device.dns_name
}

output "secret_arns" {
  description = "Secrets to populate out of band before the first deploy."
  value       = { for k, s in aws_secretsmanager_secret.fleetd : k => s.arn }
}

output "kms_key_arn" {
  value = aws_kms_key.fleetgate.arn
}
