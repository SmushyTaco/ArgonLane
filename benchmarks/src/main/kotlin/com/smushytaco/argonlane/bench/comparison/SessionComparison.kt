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

@file:Suppress("KaptKotlinCompilerPlugin")

package com.smushytaco.argonlane.bench.comparison

import kotlinx.serialization.json.*
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardOpenOption.CREATE_NEW
import java.security.MessageDigest
import java.util.*

/** Compares complete JMH JSON trials without changing their native scores or fork diagnostics. */
internal object SessionComparison {
    private val log = System.getLogger(SessionComparison::class.java.name)
    private const val DIGEST_KEY = "report.sha256"
    private const val HEADER = "benchmark,mode,threads,params,unit,environment,status,baseline,current,changePercent"

    /** Locates the comparison associated with a particular JMH result filename. */
    private fun companion(report: Path): Path = Path.of("$report.comparison.csv")

    /**
     * Retires the previous comparison before a result is reused or a comparison is retried.
     * Never remove an input, a symbolic link or an unrelated file occupying the companion path.
     */
    @JvmStatic
    fun invalidate(report: Path, baseline: Path?) {
        val output = companion(report)
        if (Files.notExists(output, NOFOLLOW_LINKS)) return
        require(Files.isRegularFile(output, NOFOLLOW_LINKS)
                && (!Files.exists(report) || !Files.isSameFile(output, report))
                && (baseline == null || !Files.isSameFile(output, baseline))
                && Files.newBufferedReader(output).use { it.readLine() == HEADER }) {
            "Expected a generated comparison at $output distinct from the input reports"
        }
        Files.delete(output)
    }

    /** Identifies a workload even when the user changes the order of -p flags. */
    private data class Key(val name: String, val mode: String, val threads: Int, val params: JsonObject)

    /** Keeps execution settings separate from the variable measurement values. */
    private class Trial(row: JsonObject) {
        val key = Key(row.getValue("benchmark").jsonPrimitive.content, row.getValue("mode").jsonPrimitive.content,
            row.getValue("threads").jsonPrimitive.int, row["params"]?.jsonObject ?: JsonObject(emptyMap()))
        val config = row - "primaryMetric" - "secondaryMetrics"
        private val metric = row.getValue("primaryMetric").jsonObject
        val unit = metric.getValue("scoreUnit").jsonPrimitive.content
        val score = metric.getValue("score").jsonPrimitive.doubleOrNull ?: Double.NaN
        val valid = score.isFinite() && score > 0
        val complete: Boolean

        init {
            val forks = row.getValue("forks").jsonPrimitive.int.coerceAtLeast(1)
            val iterations = row.getValue("measurementIterations").jsonPrimitive.int
            val raw = (metric["rawData"] ?: metric["rawDataHistogram"])?.jsonArray
            complete = iterations > 0 && raw != null && raw.size == forks && raw.all { it.jsonArray.size == iterations }
        }
    }

    /** Streams the report digest to detect metadata from an overwritten or different report. */
    private fun digest(path: Path): String {
        val hash = MessageDigest.getInstance("SHA-256")
        Files.newInputStream(path).use { input ->
            val buffer = ByteArray(16384)
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                hash.update(buffer, 0, count)
            }
        }
        return HexFormat.of().formatHex(hash.digest())
    }

    /** Associates the native build and launcher environment with the exact report contents. */
    @JvmStatic
    fun save(report: Path, environment: Properties) {
        environment.setProperty(DIGEST_KEY, digest(report))
        Files.newOutputStream(Path.of("$report.environment.properties")).use {
            environment.store(it, "ArgonLane JMH launcher and bundled native binary")
        }
    }

    /** A legacy report can be inspected, but cannot prove a matching execution environment. */
    private fun environment(report: Path): Properties? {
        val path = Path.of("$report.environment.properties")
        if (!Files.isRegularFile(path)) return null
        val values = Properties()
        Files.newInputStream(path).use { values.load(it) }
        if (values.remove(DIGEST_KEY) != digest(report)) return Properties()
        return values
    }

    /** Separates shifts in host configuration and native binaries from changes in benchmark scores. */
    @Suppress("kotlin:S1192")
    private fun compatibility(previous: Path, current: Path): String {
        val before = environment(previous)
        val after = environment(current)
        return when {
            before?.isEmpty == true || after?.isEmpty == true -> "stale"
            before == null || after == null -> "unverified"
            before["native.sha256"] != after["native.sha256"] -> "native-changed"
            before != after -> "changed"
            before.containsKey("metadata.error") || !before.containsKey("native.sha256") -> "unverified"
            else -> "matched"
        }
    }

    /** Retains duplicates so an ambiguous baseline is never silently selected. */
    private fun trials(path: Path) = Json.parseToJsonElement(Files.readString(path)).jsonArray
        .map { Trial(it.jsonObject) }.groupBy { it.key }

    /** Quotes text fields such as JSON parameters in the comparison CSV. */
    private fun field(value: String) = "\"" + value.replace("\"", "\"\"") + "\""

    /** Writes signed score changes for comparable pairs and reasons for all skipped comparisons. */
    @JvmStatic
    fun compare(previous: Path, current: Path) {
        require(!Files.isSameFile(previous, current)) { "Use distinct baseline and current reports" }
        invalidate(current, previous)
        val before = trials(previous)
        val after = trials(current)
        val host = compatibility(previous, current)
        val lines = mutableListOf(HEADER)
        for (key in before.keys + after.keys) {
            val a = before[key]?.singleOrNull()
            val b = after[key]?.singleOrNull()
            var change = ""
            val status = when {
                key !in before -> "new"
                key !in after -> "missing"
                a == null || b == null -> "ambiguous"
                a.config != b.config || a.unit != b.unit -> "configuration-changed"
                !a.valid || !b.valid -> "invalid"
                !a.complete || !b.complete -> "incomplete"
                host != "matched" && host != "unverified" -> "incompatible"
                else -> {
                    change = ((b.score / a.score - 1) * 100).toString()
                    if (MeasurementQuality.of(a.score, b.score).drift()) "drift" else "ok"
                }
            }
            if (status != "ok" || host != "matched") {
                log.log(System.Logger.Level.WARNING,
                    "JMH comparison $status ($host) for ${key.name} ${key.mode} ${key.params} change=$change")
            }
            lines += listOf(field(key.name), field(key.mode), key.threads, field(key.params.toString()),
                field(b?.unit ?: a?.unit ?: ""), host, status, a?.score ?: "", b?.score ?: "", change).joinToString(",")
        }
        Files.write(companion(current), lines, CREATE_NEW)
    }
}
