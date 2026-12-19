package com.witness.backend.explanation.service;

import java.io.InputStream;
import java.time.Instant;
import java.util.UUID;
import java.util.regex.Pattern;
import org.springframework.stereotype.Component;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** Bounded interpreter for the keywords used by the reviewed WIT-58 schema. No remote references. */
@Component
public class ExplanationJson {
    public static final int MAX_BYTES = 256 * 1024;
    public final JsonMapper mapper = JsonMapper.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS).build();
    private final JsonNode definitions;

    public ExplanationJson() {
        try (InputStream in = getClass().getResourceAsStream("/contracts/xai/v1/schemas.json")) {
            if (in == null) throw new IllegalStateException("Missing XAI schema resource");
            definitions = mapper.readTree(in).get("definitions");
            for (JsonNode definition : definitions) supported(definition);
        } catch (java.io.IOException e) { throw new IllegalStateException("Cannot load XAI schema", e); }
    }

    public JsonNode parse(byte[] bytes) { return mapper.readTree(bytes); }
    public byte[] bytes(JsonNode node) { return mapper.writeValueAsBytes(node); }
    public void require(String definition, JsonNode value, ExplanationFailure.Code failure) {
        if (!valid(definitions.get(definition), value, 0)) throw new ExplanationFailure(failure);
    }

    private static void supported(JsonNode rule) {
        var keywords = java.util.Set.of("$ref", "type", "properties", "required", "additionalProperties",
                "items", "minItems", "maxItems", "minLength", "maxLength", "minimum", "maximum",
                "exclusiveMinimum", "enum", "const", "pattern", "format", "anyOf", "oneOf", "allOf", "if", "then", "description");
        for (String keyword : rule.propertyNames()) {
            if (!keywords.contains(keyword)) throw new IllegalStateException("Unsupported XAI schema keyword: " + keyword);
        }
        for (JsonNode property : rule.path("properties")) supported(property);
        for (String key : new String[]{"items", "if", "then"}) if (rule.has(key)) supported(rule.get(key));
        for (String key : new String[]{"anyOf", "oneOf", "allOf"}) for (JsonNode child : rule.path(key)) supported(child);
    }

    private boolean valid(JsonNode schema, JsonNode value, int depth) {
        if (schema == null || value == null || depth > 32) return false;
        if (schema.has("$ref")) {
            String ref = schema.get("$ref").asText();
            if (!ref.startsWith("#/definitions/")) return false;
            return valid(definitions.get(ref.substring(14)), value, depth + 1);
        }
        for (String combination : new String[]{"anyOf", "oneOf", "allOf"}) {
            if (!schema.has(combination)) continue;
            int matches = 0;
            for (JsonNode child : schema.get(combination)) if (valid(child, value, depth + 1)) matches++;
            if (combination.equals("anyOf") && matches == 0
                    || combination.equals("oneOf") && matches != 1
                    || combination.equals("allOf") && matches != schema.get(combination).size()) return false;
        }
        if (schema.has("if") && valid(schema.get("if"), value, depth + 1)
                && schema.has("then") && !valid(schema.get("then"), value, depth + 1)) return false;
        if (schema.has("const") && !schema.get("const").equals(value)) return false;
        if (schema.has("enum")) {
            boolean found = false;
            for (JsonNode option : schema.get("enum")) if (option.equals(value)) found = true;
            if (!found) return false;
        }
        if (schema.has("type")) {
            boolean match = switch (schema.get("type").asText()) {
                case "object" -> value.isObject();
                case "array" -> value.isArray();
                case "string" -> value.isString();
                case "number" -> value.isNumber() && Double.isFinite(value.doubleValue());
                case "integer" -> value.isNumber() && Double.isFinite(value.doubleValue())
                        && value.doubleValue() == Math.rint(value.doubleValue());
                case "boolean" -> value.isBoolean();
                case "null" -> value.isNull();
                default -> false;
            };
            if (!match) return false;
        }
        if (value.isObject()) {
            for (JsonNode name : schema.path("required")) if (!value.has(name.asText())) return false;
            JsonNode properties = schema.path("properties");
            for (var entry : value.properties()) {
                if (properties.has(entry.getKey())) {
                    if (!valid(properties.get(entry.getKey()), entry.getValue(), depth + 1)) return false;
                } else if (schema.has("additionalProperties") && !schema.get("additionalProperties").asBoolean()) return false;
            }
        }
        if (value.isArray()) {
            if (schema.has("minItems") && value.size() < schema.get("minItems").asInt()
                    || schema.has("maxItems") && value.size() > schema.get("maxItems").asInt()) return false;
            if (schema.has("items")) for (JsonNode child : value) if (!valid(schema.get("items"), child, depth + 1)) return false;
        }
        if (value.isString()) {
            String text = value.asText();
            int length = text.codePointCount(0, text.length());
            if (schema.has("minLength") && length < schema.get("minLength").asInt()
                    || schema.has("maxLength") && length > schema.get("maxLength").asInt()
                    || schema.has("pattern") && !Pattern.compile(schema.get("pattern").asText(), Pattern.UNICODE_CHARACTER_CLASS).matcher(text).find()) return false;
            if (schema.has("format")) try {
                if (schema.get("format").asText().equals("uuid")
                        && !UUID.fromString(text).toString().equalsIgnoreCase(text)) return false;
                if (schema.get("format").asText().equals("date-time")) Instant.parse(text);
            } catch (IllegalArgumentException | java.time.format.DateTimeParseException e) { return false; }
        }
        if (value.isNumber()) {
            double n = value.doubleValue();
            if (!Double.isFinite(n) || schema.has("minimum") && n < schema.get("minimum").doubleValue()
                    || schema.has("maximum") && n > schema.get("maximum").doubleValue()
                    || schema.has("exclusiveMinimum") && n <= schema.get("exclusiveMinimum").doubleValue()) return false;
        }
        return true;
    }
}
