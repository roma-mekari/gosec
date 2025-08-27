// (c) Copyright 2016 Hewlett Packard Enterprise Development LP
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package rules

import (
	"fmt"
	"go/ast"
	"regexp"

	"github.com/securego/gosec/v2"
	"github.com/securego/gosec/v2/issue"
)

type sqlStatement struct {
	issue.MetaData
	gosec.CallList

	// Contains a list of patterns which must all match for the rule to match.
	patterns []*regexp.Regexp
}

var sqlCallIdents = map[string]map[string]int{
	"*database/sql.Conn": {
		"ExecContext":     1,
		"QueryContext":    1,
		"QueryRowContext": 1,
		"PrepareContext":  1,
	},
	"*database/sql.DB": {
		"Exec":            0,
		"ExecContext":     1,
		"Query":           0,
		"QueryContext":    1,
		"QueryRow":        0,
		"QueryRowContext": 1,
		"Prepare":         0,
		"PrepareContext":  1,
	},
	"*database/sql.Tx": {
		"Exec":            0,
		"ExecContext":     1,
		"Query":           0,
		"QueryContext":    1,
		"QueryRow":        0,
		"QueryRowContext": 1,
		"Prepare":         0,
		"PrepareContext":  1,
	},
	"*github.com/jmoiron/sqlx.Conn": {
		"ExecContext":     1,
		"QueryContext":    1,
		"QueryRowContext": 1,
		"PrepareContext":  1,

		"SelectContext":    2,
		"GetContext":       2,
		"PreparexContext":  1,
		"QueryxContext":    1,
		"QueryRowxContext": 1,
	},
	"*github.com/jmoiron/sqlx.DB": {
		"Exec":            0,
		"ExecContext":     1,
		"Query":           0,
		"QueryContext":    1,
		"QueryRow":        0,
		"QueryRowContext": 1,
		"Prepare":         0,
		"PrepareContext":  1,

		"NamedQuery":        0,
		"NamedQueryContext": 1,
		"NamedExec":         0,
		"NamedExecContext":  1,
		"Select":            1,
		"SelectContext":     2,
		"Get":               1,
		"GetContext":        2,
		"Queryx":            0,
		"QueryxContext":     1,
		"QueryRowx":         0,
		"QueryRowxContext":  1,
	},
	"*github.com/jmoiron/sqlx.Tx": {
		"Exec":            0,
		"ExecContext":     1,
		"Query":           0,
		"QueryContext":    1,
		"QueryRow":        0,
		"QueryRowContext": 1,
		"Prepare":         0,
		"PrepareContext":  1,

		"NamedQuery":        0,
		"NamedQueryContext": 1,
		"NamedExec":         0,
		"NamedExecContext":  1,
		"Select":            1,
		"SelectContext":     2,
		"Queryx":            0,
		"QueryxContext":     1,
		"QueryRowx":         0,
		"QueryRowxContext":  1,
		"Get":               1,
		"GetContext":        2,
	},
	"sqlx": {
		"NamedExec": 1,
	},
}

// findQueryArg locates the argument taking raw SQL
func findQueryArg(call *ast.CallExpr, ctx *gosec.Context) (ast.Expr, error) {
	typeName, fnName, err := gosec.GetCallInfo(call, ctx)
	if err != nil {
		return nil, err
	}
	i := -1
	if ni, ok := sqlCallIdents[typeName]; ok {
		if i, ok = ni[fnName]; !ok {
			i = -1
		}
	}
	if i == -1 {
		return nil, fmt.Errorf("SQL argument index not found for %s.%s", typeName, fnName)
	}
	if i >= len(call.Args) {
		return nil, nil
	}
	query := call.Args[i]
	return query, nil
}

func (s *sqlStatement) ID() string {
	return s.MetaData.ID
}

// See if the string matches the patterns for the statement.
func (s *sqlStatement) MatchPatterns(str string) bool {
	for _, pattern := range s.patterns {
		if !pattern.MatchString(str) {
			return false
		}
	}
	return true
}

type sqlStrConcat struct {
	sqlStatement
	// Track variables containing SQL queries across assignments
	sqlVariables map[string]bool
}

func (s *sqlStrConcat) ID() string {
	return s.MetaData.ID
}

// findInjectionInBranch walks diwb a set if expressions, and will create new issues if it finds SQL injections
// This method assumes you've already verified that the branch contains SQL syntax
func (s *sqlStrConcat) findInjectionInBranch(ctx *gosec.Context, branch []ast.Expr) *ast.BinaryExpr {
	for _, node := range branch {
		be, ok := node.(*ast.BinaryExpr)
		if !ok {
			continue
		}

		operands := gosec.GetBinaryExprOperands(be)

		for _, op := range operands {
			if _, ok := op.(*ast.BasicLit); ok {
				continue
			}

			if ident, ok := op.(*ast.Ident); ok && s.checkObject(ident, ctx) {
				continue
			}

			return be
		}
	}
	return nil
}

// see if we can figure out what it is
func (s *sqlStrConcat) checkObject(n *ast.Ident, c *gosec.Context) bool {
	if n.Obj != nil {
		return n.Obj.Kind != ast.Var && n.Obj.Kind != ast.Fun
	}

	// Try to resolve unresolved identifiers using other files in same package
	for _, file := range c.PkgFiles {
		if node, ok := file.Scope.Objects[n.String()]; ok {
			return node.Kind != ast.Var && node.Kind != ast.Fun
		}
	}
	return false
}

// trackSQLVariable marks a variable as containing SQL content
func (s *sqlStrConcat) trackSQLVariable(varName string) {
	if s.sqlVariables == nil {
		s.sqlVariables = make(map[string]bool)
	}
	s.sqlVariables[varName] = true
}

// isSQLVariable checks if a variable is tracked as containing SQL
func (s *sqlStrConcat) isSQLVariable(varName string) bool {
	if s.sqlVariables == nil {
		return false
	}
	return s.sqlVariables[varName]
}

// checkMultiStepConcatenation detects multi-step SQL concatenation patterns
func (s *sqlStrConcat) checkMultiStepConcatenation(stmt *ast.AssignStmt, ctx *gosec.Context) (*issue.Issue, error) {
	if len(stmt.Lhs) != 1 || len(stmt.Rhs) != 1 {
		return nil, nil
	}

	// Check if left-hand side is an identifier (variable being assigned)
	lhsIdent, ok := stmt.Lhs[0].(*ast.Ident)
	if !ok {
		return nil, nil
	}

	// Check if right-hand side is a binary expression (concatenation)
	rhsBinary, ok := stmt.Rhs[0].(*ast.BinaryExpr)
	if !ok {
		return nil, nil
	}

	operands := gosec.GetBinaryExprOperands(rhsBinary)
	if len(operands) < 2 {
		return nil, nil
	}

	// Check if any operand references the same variable being assigned (self-concatenation)
	// or if any operand is a known SQL variable
	var sqlFound, userInputFound bool

	for _, op := range operands {
		if opIdent, ok := op.(*ast.Ident); ok {
			// Check if this operand is the same variable being assigned (e.g., query = query + ...)
			if opIdent.Name == lhsIdent.Name {
				// Check if this variable already contains SQL
				if s.isSQLVariable(lhsIdent.Name) {
					sqlFound = true
				}
				continue
			}

			// Check if this operand is a tracked SQL variable
			if s.isSQLVariable(opIdent.Name) {
				sqlFound = true
				continue
			}

			// Check if this is user input (not a constant)
			if !s.checkObject(opIdent, ctx) {
				userInputFound = true
			}
		} else if basicLit, ok := op.(*ast.BasicLit); ok {
			// Check if this literal contains SQL keywords
			if str, err := gosec.GetString(basicLit); err == nil {
				if s.MatchPatterns(str) {
					sqlFound = true
				}
			}
		}
	}

	// If we found SQL content being concatenated with user input
	if sqlFound && userInputFound {
		s.trackSQLVariable(lhsIdent.Name) // Track this variable as containing SQL
		return ctx.NewIssue(rhsBinary, s.ID(), s.What, s.Severity, s.Confidence), nil
	}

	// If we found SQL content, track the variable
	if sqlFound {
		s.trackSQLVariable(lhsIdent.Name)
	}

	return nil, nil
}

// checkQuery verifies if the query parameters is a string concatenation
func (s *sqlStrConcat) checkQuery(call *ast.CallExpr, ctx *gosec.Context) (*issue.Issue, error) {
	query, err := findQueryArg(call, ctx)
	if err != nil {
		return nil, err
	}

	if be, ok := query.(*ast.BinaryExpr); ok {
		operands := gosec.GetBinaryExprOperands(be)
		if start, ok := operands[0].(*ast.BasicLit); ok {
			if str, e := gosec.GetString(start); e == nil {
				if !s.MatchPatterns(str) {
					return nil, nil
				}
			}
			for _, op := range operands[1:] {
				if _, ok := op.(*ast.BasicLit); ok {
					continue
				}
				if op, ok := op.(*ast.Ident); ok && s.checkObject(op, ctx) {
					continue
				}
				return ctx.NewIssue(be, s.ID(), s.What, s.Severity, s.Confidence), nil
			}
		}
	}

	// Handle the case where an injection occurs as an infixed string concatenation, ie "SELECT * FROM foo WHERE name = '" + os.Args[0] + "' AND 1=1"
	if id, ok := query.(*ast.Ident); ok {
		var match bool
		for _, str := range gosec.GetIdentStringValuesRecursive(id) {
			if s.MatchPatterns(str) {
				match = true
				break
			}
		}

		if !match {
			return nil, nil
		}

		switch decl := id.Obj.Decl.(type) {
		case *ast.AssignStmt:
			if injection := s.findInjectionInBranch(ctx, decl.Rhs); injection != nil {
				return ctx.NewIssue(injection, s.ID(), s.What, s.Severity, s.Confidence), nil
			}
		}
	}

	return nil, nil
}

// Checks SQL query concatenation issues such as "SELECT * FROM table WHERE " + " ' OR 1=1"
func (s *sqlStrConcat) Match(n ast.Node, ctx *gosec.Context) (*issue.Issue, error) {
	switch stmt := n.(type) {
	case *ast.AssignStmt:
		// First check for multi-step concatenation patterns
		if issue, err := s.checkMultiStepConcatenation(stmt, ctx); issue != nil || err != nil {
			return issue, err
		}

		// Then check for existing single-step patterns
		for _, expr := range stmt.Rhs {
			if sqlQueryCall, ok := expr.(*ast.CallExpr); ok && s.ContainsCallExpr(expr, ctx) != nil {
				return s.checkQuery(sqlQueryCall, ctx)
			}
		}
	case *ast.ExprStmt:
		if sqlQueryCall, ok := stmt.X.(*ast.CallExpr); ok && s.ContainsCallExpr(stmt.X, ctx) != nil {
			return s.checkQuery(sqlQueryCall, ctx)
		}
	}

	return nil, nil
}

// NewSQLStrConcat looks for cases where we are building SQL strings via concatenation
func NewSQLStrConcat(id string, _ gosec.Config) (gosec.Rule, []ast.Node) {
	rule := &sqlStrConcat{
		sqlStatement: sqlStatement{
			patterns: []*regexp.Regexp{
				regexp.MustCompile("(?i)(SELECT|DELETE|INSERT|UPDATE|INTO|FROM|WHERE)( |\n|\r|\t)"),
			},
			MetaData: issue.MetaData{
				ID:         id,
				Severity:   issue.Medium,
				Confidence: issue.High,
				What:       "SQL string concatenation",
			},
			CallList: gosec.NewCallList(),
		},
		sqlVariables: make(map[string]bool),
	}

	for s, si := range sqlCallIdents {
		for i := range si {
			rule.Add(s, i)
		}
	}
	return rule, []ast.Node{(*ast.AssignStmt)(nil), (*ast.ExprStmt)(nil)}
}

type sqlStrFormat struct {
	gosec.CallList
	sqlStatement
	fmtCalls      gosec.CallList
	noIssue       gosec.CallList
	noIssueQuoted gosec.CallList
	// Track variables containing SQL queries across assignments
	sqlVariables map[string]bool
}

// see if we can figure out what it is
func (s *sqlStrFormat) constObject(e ast.Expr, c *gosec.Context) bool {
	n, ok := e.(*ast.Ident)
	if !ok {
		return false
	}

	if n.Obj != nil {
		return n.Obj.Kind == ast.Con
	}

	// Try to resolve unresolved identifiers using other files in same package
	for _, file := range c.PkgFiles {
		if node, ok := file.Scope.Objects[n.String()]; ok {
			return node.Kind == ast.Con
		}
	}
	return false
}

// trackSQLVariable marks a variable as containing SQL content
func (s *sqlStrFormat) trackSQLVariable(varName string) {
	if s.sqlVariables == nil {
		s.sqlVariables = make(map[string]bool)
	}
	s.sqlVariables[varName] = true
}

// isSQLVariable checks if a variable is tracked as containing SQL
func (s *sqlStrFormat) isSQLVariable(varName string) bool {
	if s.sqlVariables == nil {
		return false
	}
	return s.sqlVariables[varName]
}

// checkMultiStepFormatting detects multi-step SQL formatting patterns like:
// query = fmt.Sprintf("%s AND field = %s", query, userInput)
func (s *sqlStrFormat) checkMultiStepFormatting(stmt *ast.AssignStmt, ctx *gosec.Context) (*issue.Issue, error) {
	if len(stmt.Lhs) != 1 || len(stmt.Rhs) != 1 {
		return nil, nil
	}

	// Check if left-hand side is an identifier (variable being assigned)
	lhsIdent, ok := stmt.Lhs[0].(*ast.Ident)
	if !ok {
		return nil, nil
	}

	// Check if right-hand side is a fmt.Sprintf call
	rhsCall, ok := stmt.Rhs[0].(*ast.CallExpr)
	if !ok {
		return nil, nil
	}

	// Check if this is a fmt formatting call
	if s.fmtCalls.ContainsPkgCallExpr(rhsCall, ctx, false) == nil {
		return nil, nil
	}

	if len(rhsCall.Args) < 1 {
		return nil, nil
	}

	// Check the format string
	var formatter string
	if arg, err := gosec.GetString(rhsCall.Args[0]); err == nil {
		formatter = arg
	} else {
		return nil, nil
	}

	// Check if the format string contains SQL patterns
	var sqlFound bool
	if s.MatchPatterns(formatter) {
		sqlFound = true
	}

	// Check format arguments for SQL variables and user input
	var existingSQLFound, userInputFound bool
	if len(rhsCall.Args) > 1 {
		for _, arg := range rhsCall.Args[1:] {
			if argIdent, ok := arg.(*ast.Ident); ok {
				// Check if this argument is the same variable being assigned (self-reference)
				if argIdent.Name == lhsIdent.Name {
					if s.isSQLVariable(lhsIdent.Name) {
						existingSQLFound = true
					}
					continue
				}

				// Check if this argument is a tracked SQL variable
				if s.isSQLVariable(argIdent.Name) {
					existingSQLFound = true
					continue
				}

				// Check if this is user input (not a constant)
				if !s.constObject(arg, ctx) {
					userInputFound = true
				}
			} else {
				// Non-identifier arguments (like function calls, struct fields) are considered user input
				if s.noIssueQuoted.ContainsPkgCallExpr(arg, ctx, true) == nil {
					userInputFound = true
				}
			}
		}
	}

	// If we found SQL formatting with user input, this is a potential injection
	if (sqlFound || existingSQLFound) && userInputFound {
		s.trackSQLVariable(lhsIdent.Name) // Track this variable as containing SQL
		return ctx.NewIssue(rhsCall, s.ID(), s.What, s.Severity, s.Confidence), nil
	}

	// If we found SQL content, track the variable
	if sqlFound || existingSQLFound {
		s.trackSQLVariable(lhsIdent.Name)
	}

	return nil, nil
}

func (s *sqlStrFormat) checkQuery(call *ast.CallExpr, ctx *gosec.Context) (*issue.Issue, error) {
	query, err := findQueryArg(call, ctx)
	if err != nil {
		return nil, err
	}

	if ident, ok := query.(*ast.Ident); ok && ident.Obj != nil {
		decl := ident.Obj.Decl
		if assign, ok := decl.(*ast.AssignStmt); ok {
			for _, expr := range assign.Rhs {
				issue := s.checkFormatting(expr, ctx)
				if issue != nil {
					return issue, err
				}
			}
		}
	}

	return nil, nil
}

func (s *sqlStrFormat) checkFormatting(n ast.Node, ctx *gosec.Context) *issue.Issue {
	// argIndex changes the function argument which gets matched to the regex
	argIndex := 0
	if node := s.fmtCalls.ContainsPkgCallExpr(n, ctx, false); node != nil {
		// if the function is fmt.Fprintf, search for SQL statement in Args[1] instead
		if sel, ok := node.Fun.(*ast.SelectorExpr); ok {
			if sel.Sel.Name == "Fprintf" {
				// if os.Stderr or os.Stdout is in Arg[0], mark as no issue
				if arg, ok := node.Args[0].(*ast.SelectorExpr); ok {
					if ident, ok := arg.X.(*ast.Ident); ok {
						if s.noIssue.Contains(ident.Name, arg.Sel.Name) {
							return nil
						}
					}
				}
				// the function is Fprintf so set argIndex = 1
				argIndex = 1
			}
		}

		// no formatter
		if len(node.Args) == 0 {
			return nil
		}

		var formatter string

		// concats callexpr arg strings together if needed before regex evaluation
		if argExpr, ok := node.Args[argIndex].(*ast.BinaryExpr); ok {
			if fullStr, ok := gosec.ConcatString(argExpr); ok {
				formatter = fullStr
			}
		} else if arg, e := gosec.GetString(node.Args[argIndex]); e == nil {
			formatter = arg
		}
		if len(formatter) <= 0 {
			return nil
		}

		// If all formatter args are quoted or constant, then the SQL construction is safe
		if argIndex+1 < len(node.Args) {
			allSafe := true
			for _, arg := range node.Args[argIndex+1:] {
				if n := s.noIssueQuoted.ContainsPkgCallExpr(arg, ctx, true); n == nil && !s.constObject(arg, ctx) {
					allSafe = false
					break
				}
			}
			if allSafe {
				return nil
			}
		}
		if s.MatchPatterns(formatter) {
			return ctx.NewIssue(n, s.ID(), s.What, s.Severity, s.Confidence)
		}
	}
	return nil
}

// Check SQL query formatting issues such as "fmt.Sprintf("SELECT * FROM foo where '%s', userInput)"
func (s *sqlStrFormat) Match(n ast.Node, ctx *gosec.Context) (*issue.Issue, error) {
	switch stmt := n.(type) {
	case *ast.AssignStmt:
		// First check for multi-step formatting patterns
		if issue, err := s.checkMultiStepFormatting(stmt, ctx); issue != nil || err != nil {
			return issue, err
		}

		// Then check for existing single-step patterns
		for _, expr := range stmt.Rhs {
			if call, ok := expr.(*ast.CallExpr); ok {
				selector, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					continue
				}
				sqlQueryCall, ok := selector.X.(*ast.CallExpr)
				if ok && s.ContainsCallExpr(sqlQueryCall, ctx) != nil {
					issue, err := s.checkQuery(sqlQueryCall, ctx)
					if err == nil && issue != nil {
						return issue, err
					}
				}
			}
			if sqlQueryCall, ok := expr.(*ast.CallExpr); ok && s.ContainsCallExpr(expr, ctx) != nil {
				return s.checkQuery(sqlQueryCall, ctx)
			}
		}
	case *ast.ExprStmt:
		if sqlQueryCall, ok := stmt.X.(*ast.CallExpr); ok && s.ContainsCallExpr(stmt.X, ctx) != nil {
			return s.checkQuery(sqlQueryCall, ctx)
		}
	}
	return nil, nil
}

// NewSQLStrFormat looks for cases where we're building SQL query strings using format strings
func NewSQLStrFormat(id string, _ gosec.Config) (gosec.Rule, []ast.Node) {
	rule := &sqlStrFormat{
		CallList:      gosec.NewCallList(),
		fmtCalls:      gosec.NewCallList(),
		noIssue:       gosec.NewCallList(),
		noIssueQuoted: gosec.NewCallList(),
		sqlVariables:  make(map[string]bool),
		sqlStatement: sqlStatement{
			patterns: []*regexp.Regexp{
				regexp.MustCompile("(?i)(SELECT|DELETE|INSERT|UPDATE|INTO|FROM|WHERE)( |\n|\r|\t)"),
				regexp.MustCompile("%[^bdoxXfFp]"),
			},
			MetaData: issue.MetaData{
				ID:         id,
				Severity:   issue.Medium,
				Confidence: issue.High,
				What:       "SQL string formatting",
			},
		},
	}
	for s, si := range sqlCallIdents {
		for i := range si {
			rule.Add(s, i)
		}
	}
	rule.fmtCalls.AddAll("fmt", "Sprint", "Sprintf", "Sprintln", "Fprintf")
	rule.noIssue.AddAll("os", "Stdout", "Stderr")
	rule.noIssueQuoted.Add("github.com/lib/pq", "QuoteIdentifier")

	return rule, []ast.Node{(*ast.AssignStmt)(nil), (*ast.ExprStmt)(nil)}
}
