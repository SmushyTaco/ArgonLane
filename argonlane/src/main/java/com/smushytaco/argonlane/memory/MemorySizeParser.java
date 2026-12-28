/*
 * Copyright 2026 Nikan Radan
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.smushytaco.argonlane.memory;

/**
 * Evaluates bounded size expressions directly. Only parentheses recurse, so a long
 * sequence of operators consumes constant stack space.
 */
final class MemorySizeParser {
    /** Maximum input length before any scanning or trimming. */
    static final int MAX_LENGTH = 1024;
    /** Maximum simultaneous open parentheses. */
    static final int MAX_DEPTH = 16;

    /** Recognizes an automatic setting without scanning beyond the expression length limit. */
    static boolean isAutomatic(String text) {
        return matchesToken(text, "automatic");
    }

    /** Recognizes an unlimited budget under the same length and whitespace rules. */
    static boolean isUnlimited(String text) {
        return matchesToken(text, "unlimited");
    }

    /** Matches a complete standalone token without creating a trimmed string. */
    private static boolean matchesToken(String text, String token) {
        if (text.length() > MAX_LENGTH) return false;
        int start = skipSpace(text, 0);
        return text.regionMatches(true, start, token, 0, token.length())
                && skipSpace(text, start + token.length()) == text.length();
    }

    private final String text;
    private int position;

    private MemorySizeParser(String text, int start) {
        this.text = text;
        position = start;
    }

    /** Returns the byte count. Single literals skip the parser object and intermediate operands. */
    static long parseBytes(String text) {
        if (text.length() > MAX_LENGTH) throw error(MAX_LENGTH, "Memory expression exceeds " + MAX_LENGTH + " characters");
        int start = skipSpace(text, 0);
        int end = digitsEnd(text, start);
        if (start != end) {
            int unit = skipSpace(text, end);
            int limit = symbolEnd(text, unit);
            if (limit > unit && skipSpace(text, limit) == text.length()) {
                return bytes(number(text, start, end), text, unit, limit);
            }
        }
        var parser = new MemorySizeParser(text, start);
        var result = parser.sum(0);
        if (parser.position != text.length()) throw error(parser.position, "Expected an operator or end of input");
        if (!result.size) throw error(start, "Expected a memory size with a unit");
        return result.amount;
    }

    /** Adds and subtracts compatible quantities from left to right. */
    private Value sum(int depth) {
        var left = product(depth);
        while (at('+') || at('-')) {
            int operator = position;
            advance();
            var right = product(depth);
            if (left.size != right.size) throw error(operator, "Cannot add or subtract a size and a unitless number");
            if (text.charAt(operator) == '+') {
                if (right.amount > Long.MAX_VALUE - left.amount) throw error(operator, "Addition overflow");
                left = new Value(left.amount + right.amount, left.size);
            } else {
                if (right.amount > left.amount) throw error(operator, "Negative result");
                left = new Value(left.amount - right.amount, left.size);
            }
        }
        return left;
    }

    /** Evaluates products and exact quotients without introducing fractional bytes. */
    private Value product(int depth) {
        var left = primary(depth);
        while (at('*') || at('/')) {
            int operator = position;
            advance();
            var right = primary(depth);
            if (text.charAt(operator) == '*') {
                if (left.size && right.size) throw error(operator, "Cannot multiply two sizes");
                if (right.amount != 0 && left.amount > Long.MAX_VALUE / right.amount)
                    throw error(operator, "Multiplication overflow");
                left = new Value(left.amount * right.amount, left.size || right.size);
            } else {
                if (right.size) throw error(operator, "Divisor must be unitless");
                if (right.amount == 0) throw error(operator, "Division by zero");
                if (left.amount % right.amount != 0) throw error(operator, "Division must be exact");
                left = new Value(left.amount / right.amount, left.size);
            }
        }
        return left;
    }

    /** Reads a parenthesized expression, size literal or unitless factor. */
    private Value primary(int depth) {
        if (at('(')) {
            if (depth == MAX_DEPTH) throw error(position, "Parentheses nested more than " + MAX_DEPTH + " levels");
            advance();
            var value = sum(depth + 1);
            if (!at(')')) throw error(position, "Expected closing parenthesis");
            advance();
            return value;
        }
        int end = digitsEnd(text, position);
        if (end == position) throw error(position, "Expected an integer or opening parenthesis");
        long amount = number(text, position, end);
        position = skipSpace(text, end);
        int limit = symbolEnd(text, position);
        if (limit == position) return new Value(amount, false);
        long count = bytes(amount, text, position, limit);
        position = skipSpace(text, limit);
        return new Value(count, true);
    }

    /** Checks the next token without consuming it. */
    private boolean at(char token) {
        return position < text.length() && text.charAt(position) == token;
    }

    /** Consumes one operator or parenthesis and any following whitespace. */
    private void advance() {
        position = skipSpace(text, position + 1);
    }

    /** Returns the first non-whitespace position or the end of input. */
    private static int skipSpace(String text, int start) {
        int index = start;
        while (index < text.length() && Character.isWhitespace(text.charAt(index))) index++;
        return index;
    }

    /** Scans the ASCII digits of a single integer. */
    private static int digitsEnd(String text, int start) {
        int index = start;
        while (index < text.length() && text.charAt(index) >= '0' && text.charAt(index) <= '9') index++;
        return index;
    }

    /** Scans a potential unit symbol. Only the exact symbols in MemoryUnit are accepted. */
    private static int symbolEnd(String text, int start) {
        int index = start;
        while (index < text.length() && Character.isLetter(text.charAt(index))) index++;
        return index;
    }

    /** Parses the scanned digits without allocating a substring. */
    private static long number(String text, int start, int end) {
        try {
            return Long.parseLong(text, start, end, 10);
        } catch (NumberFormatException _) {
            throw error(start, "Integer exceeds the supported range");
        }
    }

    /** Resolves a case-sensitive unit and checks conversion to bytes. */
    private static long bytes(long amount, String text, int start, int end) {
        try {
            return MemoryUnit.fromSymbol(text.substring(start, end)).toBytes(amount);
        } catch (IllegalArgumentException _) {
            throw error(start, "Unknown memory unit");
        } catch (ArithmeticException _) {
            throw error(start, "Byte count overflow");
        }
    }

    /** Reports the offending token without echoing the configuration value. */
    private static IllegalArgumentException error(int position, String reason) {
        return new IllegalArgumentException(reason + " at position " + position);
    }

    /** A nonnegative integer with its dimension preserved even when zero. */
    private record Value(long amount, boolean size) {}
}
