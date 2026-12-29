output "application_url" {
  description = "HTTP URL for the deployed application"
  value       = "http://${aws_lb.app.dns_name}"
}

output "instance_public_ip" {
  value = aws_instance.app.public_ip
}

output "atlas_cluster_name" {
  value = mongodbatlas_cluster.app.name
}
