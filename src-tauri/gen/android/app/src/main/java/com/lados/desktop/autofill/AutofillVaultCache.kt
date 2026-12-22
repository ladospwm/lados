package com.lados.desktop.autofill

import org.json.JSONArray
import java.util.concurrent.CopyOnWriteArrayList

/**
 * In-memory autofill credentials for the current unlocked session.
 * Cleared when the vault locks or the process dies — never written to disk.
 */
object AutofillVaultCache {
  data class Entry(
    val id: String,
    val title: String,
    val username: String,
    val password: String,
    val urls: List<String>,
  )

  private val entries = CopyOnWriteArrayList<Entry>()

  @Volatile
  var unlocked: Boolean = false
    private set

  fun publish(json: String) {
    val parsed = ArrayList<Entry>()
    val array = JSONArray(json)
    for (i in 0 until array.length()) {
      val obj = array.getJSONObject(i)
      val urls = ArrayList<String>()
      obj.optString("url").takeIf { it.isNotEmpty() }?.let { urls.add(it) }
      val extras = obj.optJSONArray("additionalUrls")
      if (extras != null) {
        for (j in 0 until extras.length()) {
          extras.optString(j).takeIf { it.isNotEmpty() }?.let { urls.add(it) }
        }
      }
      parsed.add(
        Entry(
          id = obj.optString("id"),
          title = obj.optString("title"),
          username = obj.optString("username"),
          password = obj.optString("password"),
          urls = urls,
        ),
      )
    }
    entries.clear()
    entries.addAll(parsed)
    unlocked = true
  }

  fun clear() {
    entries.clear()
    unlocked = false
  }

  fun matchesForHost(pageHost: String?): List<Entry> {
    if (!unlocked || pageHost.isNullOrBlank()) return emptyList()
    val page = normalizeHost(pageHost) ?: return emptyList()
    data class Ranked(val entry: Entry, val rank: Int)
    val ranked = ArrayList<Ranked>()
    for (entry in entries) {
      var best = 0
      for (url in entry.urls) {
        val entryHost = normalizeHost(hostOf(url) ?: continue) ?: continue
        val rank = when {
          page == entryHost -> 2
          page.endsWith(".$entryHost") -> 1
          else -> 0
        }
        if (rank > best) best = rank
      }
      if (best > 0) ranked.add(Ranked(entry, best))
    }
    ranked.sortWith(compareByDescending<Ranked> { it.rank }.thenBy { it.entry.title.lowercase() })
    return ranked.map { it.entry }
  }

  private fun hostOf(url: String): String? {
    val trimmed = url.trim()
    if (trimmed.isEmpty()) return null
    val rest = trimmed.substringAfter("://", trimmed)
    val authority = rest.split('/', '?', '#').firstOrNull() ?: return null
    val host = authority.substringAfterLast('@').substringBefore(':')
    return host.lowercase().takeIf { it.isNotEmpty() }
  }

  private fun normalizeHost(host: String): String? {
    val h = host.trim().lowercase()
    if (h.isEmpty()) return null
    return h.removePrefix("www.")
  }
}
