package imapmail

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
	"github.com/orangeboyChen/qqmail-mcp/internal/mail"
)

func searchCriteria(s mail.Search) (imap.SearchCriteria, error) {
	c := imap.SearchCriteria{}
	for _, term := range []string{s.From, s.To, s.Subject, s.Body} {
		if len(term) > 512 || strings.ContainsAny(term, "\r\n\x00") {
			return c, errors.New("invalid search term")
		}
	}
	if s.From != "" {
		c.Header = append(c.Header, imap.SearchCriteriaHeaderField{Key: "From", Value: s.From})
	}
	if s.Subject != "" {
		c.Header = append(c.Header, imap.SearchCriteriaHeaderField{Key: "Subject", Value: s.Subject})
	}
	if s.To != "" {
		to := func(field string) imap.SearchCriteria {
			return imap.SearchCriteria{Header: []imap.SearchCriteriaHeaderField{{Key: field, Value: s.To}}}
		}
		c.Or = append(c.Or, [2]imap.SearchCriteria{to("To"), {Or: [][2]imap.SearchCriteria{{to("Cc"), to("Bcc")}}}})
	}
	if s.Body != "" {
		c.Body = []string{s.Body}
	}
	for value, dest := range map[*time.Time]string{&c.Since: s.Since, &c.Before: s.Before} {
		if dest != "" {
			if date, err := time.Parse(time.DateOnly, dest); err == nil {
				*value = date
			} else {
				return c, errors.New("search dates must use YYYY-MM-DD")
			}
		}
	}
	for _, flag := range s.Flags {
		if !slices.Contains([]string{`\Seen`, `\Flagged`, `\Answered`, `\Draft`, `\Deleted`}, flag) {
			return c, errors.New("invalid search flag")
		}
		c.Flag = append(c.Flag, imap.Flag(flag))
	}
	if !slices.Contains(c.Flag, imap.FlagDeleted) {
		c.NotFlag = []imap.Flag{imap.FlagDeleted}
	}
	if s.Unread {
		c.NotFlag = append(c.NotFlag, imap.FlagSeen)
	}
	return c, nil
}

func (a *Adapter) List(ctx context.Context, account mail.Account, folder string, search mail.Search, limit int, cursor string) (out []mail.Message, next string, err error) {
	criteria, err := searchCriteria(search)
	if err != nil {
		return nil, "", err
	}
	out = []mail.Message{}
	limit = min(max(limit, 1), 100)
	err = a.run(ctx, account, func(c *imapclient.Client) error {
		snap, err := selected(c, folder, false)
		if err != nil {
			return err
		}
		end := snap.Next - 1
		if cursor != "" {
			loc, err := mail.ParseID(cursor)
			if err != nil || loc.Account != account.ID || loc.Folder != folder || loc.Epoch != snap.Epoch {
				return mail.ErrStale
			}
			end = min(end, loc.UID)
		}
		for windows := 0; end > 0 && windows < 8; windows++ {
			start := max(end, 512) - 511
			var set imap.UIDSet
			set.AddRange(imap.UID(start), imap.UID(end))
			criteria.UID = []imap.UIDSet{set}
			found, err := c.UIDSearch(&criteria, nil).Wait()
			if err != nil {
				return errors.New("mail server rejected search criteria")
			}
			uids := found.AllUIDs()
			slices.Sort(uids)
			slices.Reverse(uids)
			end = start - 1
			room := limit - len(out)
			if len(uids) > room {
				uids = uids[:room]
				end = uint32(uids[len(uids)-1]) - 1
			}
			if len(uids) > 0 {
				rows, err := fetch(c, imap.UIDSetNum(uids...))
				if err != nil {
					return err
				}
				slices.SortFunc(rows, func(a, b *imapclient.FetchMessageBuffer) int { return -cmp.Compare(a.UID, b.UID) })
				for _, row := range rows {
					out = append(out, metadata(account.ID, folder, snap.Epoch, row))
				}
			}
			if len(out) >= limit {
				break
			}
		}
		if end > 0 {
			next = (mail.Location{Account: account.ID, Folder: folder, Epoch: snap.Epoch, UID: end}).ID()
		}
		return nil
	})
	return
}
