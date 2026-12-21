output "public_ip" {
  value = aws_instance.k3s.public_ip
}

output "ssh_command" {
  value = var.ssh_public_key == "" ? "no SSH key set: use SSM Session Manager (aws ssm start-session --target ${aws_instance.k3s.id})" : "ssh ubuntu@${aws_instance.k3s.public_ip}"
}

output "kubeconfig_hint" {
  value = "ssh ubuntu@${aws_instance.k3s.public_ip} 'sudo cat /etc/rancher/k3s/k3s.yaml' | sed 's/127.0.0.1/${aws_instance.k3s.public_ip}/' > kubeconfig.yaml"
}

output "instance_id" {
  value = aws_instance.k3s.id
}
