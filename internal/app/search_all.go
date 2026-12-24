package app

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"

	"github.com/orangeboyChen/mail-mcp/internal/mail"
	"github.com/orangeboyChen/mail-mcp/internal/mcpauth"
)

type AllMailSearch struct {
	Search     mail.Search   `json:"search,omitempty" jsonschema:"Optional filters, including unread, sender, subject, and since"`
	Folder     string        `json:"folder,omitempty" jsonschema:"Exact folder name to search in every authorized account; defaults to INBOX"`
	AllFolders bool          `json:"all_folders,omitempty" jsonschema:"Discover and search selectable folders across all authorized accounts"`
	Limit      int           `json:"limit_per_folder,omitempty" jsonschema:"Messages per folder from 1 to 20; defaults to 5"`
	After      *SearchTarget `json:"after,omitempty" jsonschema:"Copy next_folder_page here to search the remaining folders"`
}

type SearchTarget struct {
	Account string `json:"account_id"`
	Folder  string `json:"folder"`
}

type SearchGroup struct {
	SearchTarget
	Name     string         `json:"account_name"`
	Messages []mail.Message `json:"messages"`
	Cursor   string         `json:"next_message_cursor,omitempty"`
	Error    string         `json:"error,omitempty"`
}

type AllMailResults struct {
	Groups []SearchGroup `json:"groups"`
	Errors []SearchGroup `json:"folder_discovery_errors,omitempty"`
	Next   *SearchTarget `json:"next_folder_page,omitempty"`
}

type searchLocation struct {
	account mail.Account
	folder  string
}

func (s *Service) SearchAll(ctx context.Context, input AllMailSearch) (AllMailResults, error) {
	result := AllMailResults{Groups: []SearchGroup{}}
	if (input.AllFolders && input.Folder != "") || (input.Folder != "" && !mail.ValidFolder(input.Folder)) {
		return result, errors.New("choose all_folders or a single valid folder")
	}
	if input.Limit == 0 {
		input.Limit = 5
	}
	if input.Limit < 1 || input.Limit > 20 {
		return result, errors.New("limit_per_folder must be between 1 and 20")
	}
	if input.After != nil && (input.After.Account == "" || len(input.After.Account) > 64 || !mail.ValidFolder(input.After.Folder)) {
		return result, errors.New("invalid folder page position")
	}
	accounts, err := s.currentAccounts(ctx)
	if err != nil {
		return result, err
	}
	principal := mcpauth.From(ctx).Principal
	var authorized []mail.Account
	for _, a := range accounts {
		if _, ok := a.Access[mcpauth.AccessPrincipal(principal)]; ok {
			authorized = append(authorized, a)
		}
	}
	perAccount := make([][]searchLocation, len(authorized))
	failure := make([]*SearchGroup, len(authorized))
	searchWorkers(len(authorized), func(i int) {
		a := authorized[i]
		if !input.AllFolders {
			perAccount[i] = []searchLocation{{a, mail.Folder(input.Folder)}}
			return
		}
		folders, err := s.Mailbox.Folders(ctx, a)
		if err != nil {
			group := SearchGroup{SearchTarget: SearchTarget{Account: a.ID}, Name: a.Name(), Messages: []mail.Message{}, Error: "could not list IMAP folders"}
			failure[i] = &group
			return
		}
		for _, f := range folders {
			if f.Selectable() {
				perAccount[i] = append(perAccount[i], searchLocation{a, mail.Folder(f.Name)})
			}
		}
	})
	if err := ctx.Err(); err != nil {
		return result, err
	}
	var targets []searchLocation
	for i, locations := range perAccount {
		targets = append(targets, locations...)
		if failure[i] != nil {
			result.Errors = append(result.Errors, *failure[i])
		}
	}
	slices.SortFunc(targets, func(a, b searchLocation) int { return compareTarget(a.target(), b.target()) })
	targets = slices.CompactFunc(targets, func(a, b searchLocation) bool { return a.target() == b.target() })
	if input.After != nil {
		index, _ := slices.BinarySearchFunc(targets, *input.After, func(a searchLocation, b SearchTarget) int { return compareTarget(a.target(), b) })
		if index < len(targets) && targets[index].target() == *input.After {
			index++
		}
		targets = targets[index:]
	}
	const maxFolders = 32
	if len(targets) > maxFolders {
		next := targets[maxFolders-1].target()
		result.Next = &next
		targets = targets[:maxFolders]
	}
	result.Groups = make([]SearchGroup, len(targets))
	limit := min(input.Limit, 200/max(1, len(targets)))
	searchWorkers(len(targets), func(i int) {
		t := targets[i]
		out := SearchGroup{SearchTarget: t.target(), Name: t.account.Name(), Messages: []mail.Message{}}
		messages, cursor, err := s.Mailbox.List(ctx, t.account, t.folder, input.Search, limit, "")
		if err != nil {
			out.Error = "could not search this folder"
		} else {
			out.Cursor = cursor
			out.Messages = append(out.Messages, messages...)
		}
		result.Groups[i] = out
	})
	return result, ctx.Err()
}

func (t searchLocation) target() SearchTarget {
	return SearchTarget{Account: t.account.ID, Folder: t.folder}
}

func compareTarget(a, b SearchTarget) int {
	if order := strings.Compare(a.Account, b.Account); order != 0 {
		return order
	}
	return strings.Compare(a.Folder, b.Folder)
}

func searchWorkers(count int, run func(int)) {
	var wg sync.WaitGroup
	for worker := range min(4, count) {
		wg.Go(func() {
			for i := worker; i < count; i += 4 {
				run(i)
			}
		})
	}
	wg.Wait()
}
