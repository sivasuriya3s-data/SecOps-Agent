# Skeleton: cloud-neutral inputs; real resources land per target cloud (see ADR-009).
terraform {
  required_version = ">= 1.6"
}

variable "environment" {
  type = string
}

variable "region" {
  type        = string
  description = "Deployment region; RBI work implies India-region residency."
}

output "name" {
  value = "secops-${var.environment}"
}
