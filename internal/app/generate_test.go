package app

//go:generate go run go.uber.org/mock/mockgen -destination=mail_mock_test.go -package=app github.com/orangeboyChen/qqmail-mcp/internal/mail Mailbox,Sender
