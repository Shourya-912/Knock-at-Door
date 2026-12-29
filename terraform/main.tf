terraform {
  required_version = ">= 1.4.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 4.0"
    }
    mongodbatlas = {
      source  = "mongodb/mongodbatlas"
      version = "~> 1.30"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
  }
}

provider "aws" {
  region = var.region
}

provider "mongodbatlas" {}

locals {
  atlas_srv_host = trimprefix(
    mongodbatlas_cluster.app.connection_strings[0].standard_srv,
    "mongodb+srv://"
  )
}

data "aws_availability_zones" "available" {
  state = "available"
}

data "aws_ami" "amzn2023" {
  most_recent = true
  owners      = ["amazon"]

  filter {
    name   = "name"
    values = ["al2023-ami-*-x86_64"]
  }
}

resource "aws_vpc" "app" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = {
    Name = "knock-at-door-vpc"
  }
}

resource "aws_internet_gateway" "app" {
  vpc_id = aws_vpc.app.id

  tags = {
    Name = "knock-at-door-igw"
  }
}

resource "aws_subnet" "public" {
  count                   = 2
  vpc_id                  = aws_vpc.app.id
  cidr_block              = cidrsubnet(var.vpc_cidr, 8, count.index)
  availability_zone       = data.aws_availability_zones.available.names[count.index]
  map_public_ip_on_launch = true

  tags = {
    Name = "knock-at-door-public-${count.index + 1}"
  }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.app.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.app.id
  }

  tags = {
    Name = "knock-at-door-public"
  }
}

resource "aws_route_table_association" "public" {
  count          = 2
  subnet_id      = aws_subnet.public[count.index].id
  route_table_id = aws_route_table.public.id
}

resource "aws_security_group" "alb" {
  name        = "knock-at-door-alb-sg"
  description = "Allow public HTTP traffic to the application load balancer"
  vpc_id      = aws_vpc.app.id

  ingress {
    description = "HTTP"
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name = "knock-at-door-alb-sg"
  }
}

resource "aws_security_group" "app" {
  name        = "knock-at-door-app-sg"
  description = "Allow application traffic only from the load balancer"
  vpc_id      = aws_vpc.app.id

  ingress {
    description     = "Flask application from ALB"
    from_port       = 5000
    to_port         = 5000
    protocol        = "tcp"
    security_groups = [aws_security_group.alb.id]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name = "knock-at-door-app-sg"
  }
}

resource "aws_iam_role" "ec2" {
  name = "knock-at-door-ec2-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = "sts:AssumeRole"
      Principal = {
        Service = "ec2.amazonaws.com"
      }
    }]
  })
}

resource "aws_iam_role_policy_attachment" "ssm" {
  role       = aws_iam_role.ec2.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "ec2" {
  name = "knock-at-door-instance-profile"
  role = aws_iam_role.ec2.name
}

resource "mongodbatlas_project" "app" {
  name   = var.atlas_project_name
  org_id = var.atlas_org_id
}

resource "mongodbatlas_cluster" "app" {
  project_id                   = mongodbatlas_project.app.id
  name                         = "knock-at-door"
  cluster_type                 = "REPLICASET"
  provider_name                = "TENANT"
  backing_provider_name        = "AWS"
  provider_region_name         = "US_EAST_1"
  provider_instance_size_name  = "M0"
  mongo_db_major_version       = "7.0"
  auto_scaling_disk_gb_enabled = false
}

resource "random_password" "mongo" {
  length  = 32
  special = false
}

resource "random_password" "flask_secret" {
  length  = 48
  special = false
}

resource "mongodbatlas_database_user" "app" {
  project_id         = mongodbatlas_project.app.id
  username           = "knockatdoor-app"
  password           = random_password.mongo.result
  auth_database_name = "admin"

  roles {
    role_name     = "readWrite"
    database_name = "knockatdoor"
  }
}

resource "aws_instance" "app" {
  ami                         = data.aws_ami.amzn2023.id
  instance_type               = var.instance_type
  subnet_id                   = aws_subnet.public[0].id
  associate_public_ip_address = true
  vpc_security_group_ids      = [aws_security_group.app.id]
  iam_instance_profile        = aws_iam_instance_profile.ec2.name
  user_data_replace_on_change = true

  user_data = <<-USERDATA
    #!/bin/bash
    set -euo pipefail
    dnf update -y
    dnf install -y git python3 python3-pip

    cd /home/ec2-user
    git clone --branch ${var.github_branch} ${var.github_repo} ${var.app_dir}
    cd ${var.app_dir}/frontend-flask
    python3 -m venv /home/ec2-user/venv
    /home/ec2-user/venv/bin/pip install -r requirement.txt

    cat > /etc/sysconfig/knockatdoor <<'ENV'
    MONGO_URI=mongodb+srv://knockatdoor-app:${random_password.mongo.result}@${local.atlas_srv_host}/knockatdoor?retryWrites=true&w=majority
    SECRET_KEY=${random_password.flask_secret.result}
    ENV
    chmod 600 /etc/sysconfig/knockatdoor

    cat > /etc/systemd/system/knockatdoor.service <<'SERVICE'
    [Unit]
    Description=KnockAtDoor Flask App
    After=network-online.target
    Wants=network-online.target

    [Service]
    User=ec2-user
    WorkingDirectory=${var.app_dir}/frontend-flask
    EnvironmentFile=/etc/sysconfig/knockatdoor
    ExecStart=/home/ec2-user/venv/bin/gunicorn -b 0.0.0.0:5000 app:app
    Restart=always

    [Install]
    WantedBy=multi-user.target
    SERVICE

    chown -R ec2-user:ec2-user ${var.app_dir} /home/ec2-user/venv
    systemctl daemon-reload
    systemctl enable --now amazon-ssm-agent
    systemctl enable --now knockatdoor.service
  USERDATA

  depends_on = [
    aws_iam_role_policy_attachment.ssm,
    mongodbatlas_database_user.app,
    aws_route_table_association.public
  ]

  tags = {
    Name = "knock-at-door-instance"
  }
}

resource "mongodbatlas_project_ip_access_list" "app" {
  project_id = mongodbatlas_project.app.id
  ip_address = aws_instance.app.public_ip
  comment    = "Knock-at-Door EC2 instance"
}

resource "aws_lb" "app" {
  name               = "knock-at-door-alb"
  internal           = false
  load_balancer_type = "application"
  security_groups    = [aws_security_group.alb.id]
  subnets            = aws_subnet.public[*].id
  depends_on         = [aws_route_table_association.public]

  tags = {
    Name = "knock-at-door-alb"
  }
}

resource "aws_lb_target_group" "app" {
  name     = "knock-at-door-tg"
  port     = 5000
  protocol = "HTTP"
  vpc_id   = aws_vpc.app.id

  health_check {
    path                = "/"
    matcher             = "200-399"
    interval            = 30
    timeout             = 5
    healthy_threshold   = 2
    unhealthy_threshold = 2
  }
}

resource "aws_lb_target_group_attachment" "app" {
  target_group_arn = aws_lb_target_group.app.arn
  target_id        = aws_instance.app.id
  port             = 5000
}

resource "aws_lb_listener" "http" {
  load_balancer_arn = aws_lb.app.arn
  port              = 80
  protocol          = "HTTP"

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }
}
