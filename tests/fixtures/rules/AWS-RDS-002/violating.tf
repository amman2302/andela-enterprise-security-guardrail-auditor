resource "aws_db_instance" "db" {
  identifier = "plain-db"
  engine     = "postgres"
}
