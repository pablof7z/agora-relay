package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip27"
	"github.com/pemistahl/lingua-go"
)

type LanguageFilter struct {
	detector  lingua.LanguageDetector
	languages []lingua.Language
}

func NewLanguageFilter(languageCodes []string) (*LanguageFilter, error) {
	if len(languageCodes) == 0 {
		return nil, nil
	}

	languages := make([]lingua.Language, 0, len(languageCodes))
	for _, code := range languageCodes {
		isoCode := lingua.GetIsoCode639_1FromValue(strings.ToUpper(code))
		lang := lingua.GetLanguageFromIsoCode639_1(isoCode)
		languages = append(languages, lang)
	}

	detector := lingua.NewLanguageDetectorBuilder().
		FromLanguages(languages...).
		Build()

	return &LanguageFilter{
		detector:  detector,
		languages: languages,
	}, nil
}

func (lf *LanguageFilter) CheckEvent(ctx context.Context, event *nostr.Event) (reject bool, msg string) {
	if lf == nil {
		return false, ""
	}

	content := getMainContent(event)
	if content == "" {
		return false, ""
	}

	cleanContent := strings.Builder{}
	cleanContent.Grow(len(content))
	for block := range nip27.Parse(content) {
		if block.Pointer != nil {
			cleanContent.WriteByte(' ')
			continue
		}
		cleanContent.WriteString(block.Text)
	}

	text := cleanContent.String()
	if len(strings.TrimSpace(text)) == 0 {
		return false, ""
	}

	detectedLang, exists := lf.detector.DetectLanguageOf(text)
	if !exists {
		return true, "blocked: could not detect language"
	}

	for _, allowedLang := range lf.languages {
		if detectedLang == allowedLang {
			confidence := lf.detector.ComputeLanguageConfidence(text, allowedLang)
			if confidence >= 0.9 {
				return false, ""
			}
			return true, fmt.Sprintf("blocked: not confident enough in %s (%.2f)", allowedLang.String(), confidence)
		}
	}

	return true, fmt.Sprintf("blocked: detected language %s not in allowed list", detectedLang.String())
}

func getMainContent(event *nostr.Event) string {
	switch event.Kind {
	case 1:
		return event.Content
	case 6:
		for _, tag := range event.Tags {
			if len(tag) >= 2 && tag[0] == "e" {
				return event.Content
			}
		}
		return ""
	case 30023:
		return event.Content
	case 1111:
		root := event.Tags.GetFirst([]string{"root"})
		if root != nil && len(root.Value()) > 0 {
			return event.Content
		}
		reply := event.Tags.GetFirst([]string{"reply"})
		if reply != nil && len(reply.Value()) > 0 {
			return event.Content
		}
		return ""
	default:
		return event.Content
	}
}
