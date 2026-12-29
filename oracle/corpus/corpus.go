// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Package corpus is the structure of D42's differential inputs: every CRS
// regression payload, mutated by a fixed, seeded encoding transform
// ([Mutation]) and placed in a request position ([Placement]). The
// generators are M1 work: [Mutation.Apply] and [Placement.Request] return
// [ErrNotImplemented] until then.
package corpus

import (
	"errors"
	"fmt"

	"github.com/foulsystem/foulwaf/oracle/protocol"
)

// ErrNotImplemented marks a generator that has no implementation yet.
var ErrNotImplemented = errors.New("corpus: generator not implemented")

// Mutation is one of D42's encoding mutations. [MutationNone] keeps the
// payload as it is.
type Mutation string

const (
	MutationNone              Mutation = "none"
	MutationDoubleURLEncoding Mutation = "double_url_encoding"
	MutationOverlongUTF8      Mutation = "overlong_utf8"
	MutationFullWidth         Mutation = "full_width"
	MutationHTMLEntities      Mutation = "html_entities"
	MutationUnicodeEscapes    Mutation = "unicode_escapes"
	MutationKeywordCase       Mutation = "keyword_case"
	MutationSQLComments       Mutation = "sql_comments"
	MutationSQLWhitespace     Mutation = "sql_whitespace"
)

// Mutations lists every mutation in a fixed order.
var Mutations = []Mutation{
	MutationNone,
	MutationDoubleURLEncoding,
	MutationOverlongUTF8,
	MutationFullWidth,
	MutationHTMLEntities,
	MutationUnicodeEscapes,
	MutationKeywordCase,
	MutationSQLComments,
	MutationSQLWhitespace,
}

// Apply returns payload under the mutation. Mutations are deterministic
// given seed: the same payload and seed give the same bytes.
func (m Mutation) Apply(payload []byte, seed uint64) ([]byte, error) {
	if m == MutationNone {
		return payload, nil
	}
	return nil, fmt.Errorf("mutation %q: %w", m, ErrNotImplemented)
}

// Placement is one position of D42's placement matrix.
type Placement string

const (
	PlacementQueryArg       Placement = "query_arg"
	PlacementURLEncodedBody Placement = "urlencoded_body"
	PlacementJSON           Placement = "json"
	PlacementMultipartField Placement = "multipart_field"
	PlacementCookie         Placement = "cookie"
	PlacementHeader         Placement = "header"
	PlacementPath           Placement = "path"
)

// Placements lists every placement in a fixed order.
var Placements = []Placement{
	PlacementQueryArg,
	PlacementURLEncodedBody,
	PlacementJSON,
	PlacementMultipartField,
	PlacementCookie,
	PlacementHeader,
	PlacementPath,
}

// Request builds the score request that carries payload at the placement.
func (p Placement) Request(payload []byte) (protocol.ScoreRequest, error) {
	return protocol.ScoreRequest{}, fmt.Errorf("placement %q: %w", p, ErrNotImplemented)
}

// Case is one differential input: a payload, mutated, then placed.
type Case struct {
	// Source names the regression test the payload comes from, as
	// `<rule id>-<test id>` (e.g. `942100-1`).
	Source    string
	Payload   []byte
	Mutation  Mutation
	Placement Placement
	// Seed fixes the mutation's choices.
	Seed uint64
}

// Request returns the score request of the case.
func (c Case) Request() (protocol.ScoreRequest, error) {
	mutated, err := c.Mutation.Apply(c.Payload, c.Seed)
	if err != nil {
		return protocol.ScoreRequest{}, err
	}
	return c.Placement.Request(mutated)
}

// Expand returns the full matrix for one payload: every mutation at every
// placement, in the order of [Mutations] then [Placements].
func Expand(source string, payload []byte, seed uint64) []Case {
	cases := make([]Case, 0, len(Mutations)*len(Placements))
	for _, m := range Mutations {
		for _, p := range Placements {
			cases = append(cases, Case{Source: source, Payload: payload, Mutation: m, Placement: p, Seed: seed})
		}
	}
	return cases
}
