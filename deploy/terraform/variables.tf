variable "region" {
  description = "AWS region."
  type        = string
  default     = "us-west-2"
}

variable "name" {
  description = "Name prefix for all resources."
  type        = string
  default     = "fleetgate"
}

variable "vpc_id" {
  description = "Existing VPC to deploy into."
  type        = string
}

variable "private_subnet_ids" {
  description = "Private subnets (at least two AZs) for fleetd tasks and RDS."
  type        = list(string)
}

variable "public_subnet_ids" {
  description = "Public subnets for the load balancers."
  type        = list(string)
}

variable "image" {
  description = "fleetd container image, pinned by digest (repo@sha256:...)."
  type        = string

  validation {
    condition     = can(regex("@sha256:[0-9a-f]{64}$", var.image))
    error_message = "Pin the image by digest so a tag move cannot change what runs."
  }
}

variable "admin_certificate_arn" {
  description = "ACM certificate for the operator API HTTPS listener."
  type        = string
}

variable "admin_allowed_cidrs" {
  description = "CIDRs allowed to reach the operator API (e.g. corporate VPN egress)."
  type        = list(string)
}

variable "device_allowed_cidrs" {
  description = "CIDRs allowed to reach the device mTLS endpoint."
  type        = list(string)
  default     = ["0.0.0.0/0"]
}

variable "desired_count" {
  description = "Number of fleetd tasks."
  type        = number
  default     = 2
}

variable "db_instance_class" {
  description = "RDS instance class."
  type        = string
  default     = "db.t4g.medium"
}

variable "db_multi_az" {
  description = "Run RDS Multi-AZ."
  type        = bool
  default     = true
}
