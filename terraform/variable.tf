variable "region" {
  type    = string
  default = "us-east-1"
}

variable "vpc_cidr" {
  type        = string
  description = "CIDR block for the Terraform-managed VPC"
  default     = "10.20.0.0/16"
}

variable "instance_type" {
  type    = string
  default = "t2.micro"
}

variable "atlas_org_id" {
  type        = string
  description = "MongoDB Atlas organization ID where Terraform will create the project"
}

variable "atlas_project_name" {
  type        = string
  description = "Name of the MongoDB Atlas project managed by this Terraform stack"
  default     = "knock-at-door"
}

variable "github_repo" {
  type        = string
  description = "Public Git repository cloned by the EC2 bootstrap script"
  default     = "https://github.com/Shourya-912/Knock-at-Door.git"
}

variable "github_branch" {
  type        = string
  description = "Git branch deployed to EC2"
  default     = "main"
}

variable "app_dir" {
  type        = string
  description = "Application checkout directory on EC2"
  default     = "/home/ec2-user/Knock-at-Door"
}
