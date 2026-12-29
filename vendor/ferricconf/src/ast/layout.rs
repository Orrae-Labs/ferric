//! Compares configurations without where and how far apart their parts are written.

use super::{
    Block, Config, Directive, HostBlock, HostPattern, ListedStatement, MatchBlock,
    MatcherExpression, Operand, SnippetBlock, Statement, Value,
};
use crate::lexer::Span;

const NOWHERE: Span = Span { line: 0, column: 0 };

impl Config {
    /// Whether the configurations are equal when positions and blank lines don't count.
    #[must_use]
    pub fn is_equal_except_layout(mut self, mut other: Self) -> bool {
        clear_statements(&mut self.statements);
        clear_statements(&mut other.statements);
        self == other
    }
}

fn clear_statements(statements: &mut [ListedStatement]) {
    for ListedStatement {
        statement,
        trailing_comment: _,
        blank_lines_before,
    } in statements
    {
        *blank_lines_before = 0;
        clear_statement(statement);
    }
}

fn clear_statement(statement: &mut Statement) {
    match statement {
        Statement::Directive(Directive {
            name: _,
            args,
            block,
            span,
        }) => {
            *span = NOWHERE;
            args.iter_mut().for_each(clear_value);
            if let Some(block) = block {
                clear_block(block);
            }
        }
        Statement::HostBlock(HostBlock { hosts, block, span }) => {
            *span = NOWHERE;
            hosts.iter_mut().for_each(clear_host);
            clear_block(block);
        }
        Statement::MatchBlock(MatchBlock {
            matcher: _,
            expr,
            span,
        }) => {
            *span = NOWHERE;
            expr.iter_mut().for_each(clear_expression);
        }
        Statement::GlobalBlock(block) => clear_block(block),
        Statement::SnippetBlock(SnippetBlock {
            name: _,
            block,
            span,
        }) => {
            *span = NOWHERE;
            clear_block(block);
        }
        Statement::Comment(_, span) => *span = NOWHERE,
    }
}

fn clear_block(Block { statements, span }: &mut Block) {
    *span = NOWHERE;
    clear_statements(statements);
}

const fn clear_host(
    HostPattern {
        labels: _,
        port: _,
        protocol: _,
        span,
    }: &mut HostPattern,
) {
    *span = NOWHERE;
}

const fn clear_expression(
    MatcherExpression {
        left,
        op: _,
        right,
        span,
    }: &mut MatcherExpression,
) {
    *span = NOWHERE;
    clear_operand(left);
    clear_operand(right);
}

const fn clear_operand(operand: &mut Operand) {
    match operand {
        Operand::Identifier(_, span)
        | Operand::Placeholder(_, span)
        | Operand::String(_, span)
        | Operand::Integer(_, span)
        | Operand::Float(_, span) => *span = NOWHERE,
    }
}

const fn clear_value(value: &mut Value) {
    match value {
        Value::String(_, span)
        | Value::Integer(_, span)
        | Value::Float(_, span)
        | Value::Boolean(_, span)
        | Value::InterpolatedString(_, span) => *span = NOWHERE,
    }
}
