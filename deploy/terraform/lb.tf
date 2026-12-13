# Operator API: ALB terminates HTTPS (ACM certificate) and forwards to 8080.
resource "aws_lb" "admin" {
  name                       = "${var.name}-admin"
  load_balancer_type         = "application"
  internal                   = false
  subnets                    = var.public_subnet_ids
  security_groups            = [aws_security_group.alb.id]
  drop_invalid_header_fields = true
}

resource "aws_lb_target_group" "admin" {
  name        = "${var.name}-admin"
  port        = 8080
  protocol    = "HTTP"
  target_type = "ip"
  vpc_id      = var.vpc_id

  health_check {
    path    = "/healthz"
    matcher = "200"
  }
}

resource "aws_lb_listener" "admin_https" {
  load_balancer_arn = aws_lb.admin.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = var.admin_certificate_arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.admin.arn
  }
}

# Device endpoint: NLB with plain TCP passthrough so fleetd terminates mTLS.
resource "aws_lb" "device" {
  name                             = "${var.name}-device"
  load_balancer_type               = "network"
  internal                         = false
  subnets                          = var.public_subnet_ids
  enable_cross_zone_load_balancing = true
}

resource "aws_lb_target_group" "device" {
  name        = "${var.name}-device"
  port        = 8443
  protocol    = "TCP"
  target_type = "ip"
  vpc_id      = var.vpc_id

  # Long-lived device connections: give them time to drain on deploys.
  deregistration_delay = 120

  health_check {
    protocol = "TCP"
  }
}

resource "aws_lb_listener" "device" {
  load_balancer_arn = aws_lb.device.arn
  port              = 443
  protocol          = "TCP"

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.device.arn
  }
}
