resource "aws_db_instance" "db" {
  identifier          = "public-db"
  engine              = "postgres"
  publicly_accessible = true
  storage_encrypted   = true
}
