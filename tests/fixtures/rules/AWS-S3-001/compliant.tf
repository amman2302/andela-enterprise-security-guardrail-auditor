resource "aws_s3_bucket" "b" {
  bucket = "private-bucket"
}

resource "aws_s3_bucket_acl" "acl" {
  bucket = aws_s3_bucket.b.id
  acl    = "private"
}
