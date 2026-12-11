package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"openvasconf/internal/customer"
	"openvasconf/internal/id"
	"openvasconf/internal/networkplan"
)

// importMaxBytes bounds an import upload. An export takes about 700 bytes per
// customer, so this covers the 5,000-customer document limit with room for
// larger network lists.
const importMaxBytes = 16 << 20

// maxPendingImports bounds the validated documents held between preview and
// apply; each can be up to importMaxBytes.
const maxPendingImports = 4

// pendingImport is a validated document waiting for its confirmation. It stays
// on the server, so the confirmation token is short whatever the document size.
type pendingImport struct {
	document  customer.ExportDocument
	expiresAt time.Time
}

func (s *Server) exportConfiguration(response http.ResponseWriter, request *http.Request) {
	settings, err := s.repository.Settings(request.Context())
	if err != nil {
		s.internalError(response, err)
		return
	}
	values, err := s.repository.Customers(request.Context(), false)
	if err != nil {
		s.internalError(response, err)
		return
	}
	response.Header().Set("Content-Type", "application/json")
	response.Header().Set("Content-Disposition", `attachment; filename="openvasconf-export.json"`)
	encoder := json.NewEncoder(response)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(customer.NewExportDocument(settings, values, time.Now())); err != nil {
		s.logger.Error("export encoding failed", "error", err)
	}
}

func (s *Server) importPage(response http.ResponseWriter, request *http.Request) {
	s.render(response, request, "import.html", pageData{Title: "Import configuration", Authenticated: true})
}

func (s *Server) importPreview(response http.ResponseWriter, request *http.Request) {
	file, _, err := request.FormFile("configuration")
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		http.Error(response, fmt.Sprintf("request too large; the limit is %d MiB", importMaxBytes>>20), http.StatusRequestEntityTooLarge)
		return
	}
	if err != nil {
		s.renderImportError(response, request, errors.New("choose an openvasconf JSON export"))
		return
	}
	defer func() {
		if err := file.Close(); err != nil {
			s.logger.Error("import file close failed", "error", err)
		}
	}()
	decoder := json.NewDecoder(io.LimitReader(file, importMaxBytes))
	decoder.DisallowUnknownFields()
	var document customer.ExportDocument
	if err := decoder.Decode(&document); err != nil {
		s.renderImportError(response, request, fmt.Errorf("invalid import file: %w", err))
		return
	}
	if err := document.Validate(); err != nil {
		s.renderImportError(response, request, err)
		return
	}
	// Deleted customers keep their id and name, and import does not restore them.
	existing, err := s.repository.CustomerKeys(request.Context())
	if err != nil {
		s.internalError(response, err)
		return
	}
	byID := make(map[string]struct{}, len(existing))
	byName := make(map[string]string, len(existing))
	deletedIDs := make(map[string]struct{})
	deletedNames := make(map[string]struct{})
	for _, value := range existing {
		if value.Deleted {
			deletedIDs[value.ID] = struct{}{}
			deletedNames[strings.ToLower(value.Name)] = struct{}{}
			continue
		}
		byID[value.ID] = struct{}{}
		byName[strings.ToLower(value.Name)] = value.ID
	}
	preview := &importPreview{Customers: len(document.Customers)}
	for index, value := range document.Customers {
		preview.Networks += len(value.Networks)
		_, deletedID := deletedIDs[value.ID]
		_, deletedName := deletedNames[strings.ToLower(value.Name)]
		if deletedID || deletedName {
			s.renderImportError(response, request, fmt.Errorf("customer %q conflicts with a deleted customer, which keeps its id and name; rename the imported customer and clear its id", value.Name))
			return
		}
		_, updates := byID[value.ID]
		if !updates && value.ID == "" {
			if existingID, found := byName[strings.ToLower(value.Name)]; found {
				document.Customers[index].ID = existingID
				updates = true
			}
		} else if existingID, found := byName[strings.ToLower(value.Name)]; found && existingID != value.ID {
			s.renderImportError(response, request, fmt.Errorf("customer name %q conflicts with an existing customer", value.Name))
			return
		}
		if updates {
			preview.Updates++
		} else {
			preview.Creates++
		}
	}
	// Name matching filled in ids, so check again that no two rows share one.
	if err := document.Validate(); err != nil {
		s.renderImportError(response, request, err)
		return
	}
	token, err := s.holdImport(document)
	if err != nil {
		s.internalError(response, err)
		return
	}
	s.render(response, request, "import.html", pageData{
		Title: "Review import", Authenticated: true, Import: preview, PreviewToken: token,
	})
}

func (s *Server) importApply(response http.ResponseWriter, request *http.Request) {
	document, err := s.takeImport(request.PostForm.Get("preview_token"))
	if err != nil {
		s.renderImportError(response, request, err)
		return
	}
	settings, err := s.repository.Settings(request.Context())
	if err != nil {
		s.internalError(response, err)
		return
	}
	settings.Timezone = document.Timezone
	settings.SchedulePolicy = document.SchedulePolicy
	settings.Scanner = document.Scanner
	settings.ScanConfig = document.ScanConfig
	settings.PortList = document.PortList
	values := make([]customer.Customer, 0, len(document.Customers))
	for _, portable := range document.Customers {
		value, convertErr := importedCustomer(portable)
		if convertErr != nil {
			s.renderImportError(response, request, convertErr)
			return
		}
		values = append(values, value)
	}
	if err := s.repository.ApplyImport(request.Context(), settings, values); err != nil {
		s.renderImportError(response, request, err)
		return
	}
	s.syncer.Trigger()
	http.Redirect(response, request, "/?notice=import-applied", http.StatusSeeOther)
}

func importedCustomer(value customer.ExportCustomer) (customer.Customer, error) {
	customerID := value.ID
	var err error
	if customerID == "" {
		customerID, err = id.New()
		if err != nil {
			return customer.Customer{}, err
		}
	}
	tags, err := customer.NormalizeTags(value.Tags...)
	if err != nil {
		return customer.Customer{}, err
	}
	result := customer.Customer{
		ID: customerID, Name: strings.TrimSpace(value.Name), SafeName: networkplan.SafeName(value.Name),
		ConnectWiseCustomerName: value.ConnectWiseCustomerName,
		Description:             value.Description, Tags: tags, ScheduleWeekday: value.ScheduleWeekday,
		ScheduleMinute: value.ScheduleMinute, Timezone: value.Timezone,
		ScannerID: value.Scanner.ID, ScannerName: value.Scanner.Name,
		ScanConfigID: value.ScanConfig.ID, ScanConfigName: value.ScanConfig.Name,
		PortListID: value.PortList.ID, PortListName: value.PortList.Name,
		Networks: make([]customer.Network, 0, len(value.Networks)),
	}
	for _, input := range value.Networks {
		prefix, parseErr := networkplan.Parse(input)
		if parseErr != nil {
			return customer.Customer{}, parseErr
		}
		plan, buildErr := networkplan.Build(networkplan.Input{CustomerName: value.Name, Networks: []string{prefix.String()}})
		if buildErr != nil {
			return customer.Customer{}, buildErr
		}
		networkID, newErr := id.New()
		if newErr != nil {
			return customer.Customer{}, newErr
		}
		result.Networks = append(result.Networks, customer.Network{ID: networkID, CustomerID: customerID, Input: input, Prefix: prefix.String(), Class: string(plan.Targets[0].Class)})
	}
	return result, nil
}

// holdImport keeps a validated document for 15 minutes and returns the token
// that applies it once.
func (s *Server) holdImport(document customer.ExportDocument) (string, error) {
	token, err := id.Token(16)
	if err != nil {
		return "", err
	}
	s.importMu.Lock()
	defer s.importMu.Unlock()
	now := time.Now()
	if s.pendingImports == nil {
		s.pendingImports = make(map[string]pendingImport)
	}
	oldest := ""
	for key, value := range s.pendingImports {
		if now.After(value.expiresAt) {
			delete(s.pendingImports, key)
		} else if oldest == "" || value.expiresAt.Before(s.pendingImports[oldest].expiresAt) {
			oldest = key
		}
	}
	if len(s.pendingImports) >= maxPendingImports {
		delete(s.pendingImports, oldest)
	}
	s.pendingImports[token] = pendingImport{document: document, expiresAt: now.Add(15 * time.Minute)}
	// Free the document when it expires even if no other import request comes.
	time.AfterFunc(15*time.Minute, func() {
		s.importMu.Lock()
		defer s.importMu.Unlock()
		delete(s.pendingImports, token)
	})
	return token, nil
}

// takeImport returns the document of a confirmation and forgets it, so every
// confirmation applies at most once. Documents are lost on restart.
func (s *Server) takeImport(token string) (customer.ExportDocument, error) {
	s.importMu.Lock()
	defer s.importMu.Unlock()
	value, found := s.pendingImports[token]
	delete(s.pendingImports, token)
	if !found || time.Now().After(value.expiresAt) {
		return customer.ExportDocument{}, errors.New("import confirmation is invalid, expired, or already used; preview the file again")
	}
	return value.document, nil
}

func (s *Server) renderImportError(response http.ResponseWriter, request *http.Request, err error) {
	s.render(response, request, "import.html", pageData{Title: "Import configuration", Authenticated: true, Error: err.Error()})
}
