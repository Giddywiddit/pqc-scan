module example.com/app

go 1.24

require github.com/golang-jwt/jwt/v5 v5.2.1 // expect: - needs-review

require (
	github.com/cloudflare/circl v1.5.0 // expect: - needs-review
	github.com/google/uuid v1.6.0
	golang.org/x/crypto v0.31.0 // indirect // expect: - needs-review
	gopkg.in/square/go-jose.v2 v2.6.0 // expect: - needs-review
	filippo.io/mlkem768 v0.0.0-20240821165218-17e8d5d2ce16 // expect: - observed-resistant
)

replace golang.org/x/crypto => ../crypto
