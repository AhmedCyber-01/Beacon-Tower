variable "region" {
  description = "AWS region"
  type        = string
  default     = "eu-west-1"
}

variable "instance_type" {
  description = "t3.micro is free-tier but too small for k3s plus the app; t3.small is a few dollars a month"
  type        = string
  default     = "t3.small"
}

variable "allowed_cidr" {
  description = "Only this CIDR may reach SSH and the Kubernetes API, for example 203.0.113.7/32. No default on purpose."
  type        = string
  validation {
    condition     = can(cidrhost(var.allowed_cidr, 0)) && var.allowed_cidr != "0.0.0.0/0"
    error_message = "Give a real CIDR, not 0.0.0.0/0."
  }
}

variable "ssh_public_key" {
  description = "Contents of my SSH PUBLIC key (the .pub file). Leave empty to use SSM Session Manager only."
  type        = string
  default     = ""
}

variable "k3s_version" {
  description = "Pinned k3s release"
  type        = string
  default     = "v1.30.6+k3s1"
}

variable "root_volume_gb" {
  type    = number
  default = 20
}

variable "vpc_cidr" {
  type    = string
  default = "10.42.0.0/16"
}
