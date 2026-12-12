resource "aws_db_instance" "db" {
  identifier          = "private-db"
  engine              = "postgres"
  publicly_accessible = false
  storage_encrypted   = true
}
