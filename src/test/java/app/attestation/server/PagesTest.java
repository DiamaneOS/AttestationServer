package app.attestation.server;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.MatchResult;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The static pages: one menu, one style, one address, and links that lead somewhere. */
class PagesTest {
    private static final Path STATIC = Path.of("static");
    private static final Pattern MENU = Pattern.compile("<nav id=\"site-menu\">(.*?)</nav>", Pattern.DOTALL);
    private static final Pattern ADDRESS = Pattern.compile("<address>(.*?)</address>", Pattern.DOTALL);
    private static final Pattern CURRENT = Pattern.compile("<li aria-current=\"page\"><a href=\"([^\"]*)\">");
    private static final Pattern LINK = Pattern.compile("<a\\s[^>]*?href=\"([^\"]*)\"");

    private static Map<String, String> pages() throws IOException {
        final Map<String, String> pages = new TreeMap<>();
        try (final var files = Files.newDirectoryStream(STATIC, "*.html")) {
            for (final Path file : files) {
                final String name = file.getFileName().toString().replace(".html", "");
                pages.put(name.equals("index") ? "/" : "/" + name, Files.readString(file));
            }
        }
        assertTrue(pages.keySet().containsAll(List.of("/", "/about", "/impressum", "/privacy-policy")));
        return pages;
    }

    private static String only(final Pattern pattern, final String page, final String html) {
        final List<MatchResult> found = pattern.matcher(html).results().toList();
        assertEquals(1, found.size(), page + " " + pattern);
        return found.getFirst().group(1);
    }

    @Test
    void everyPageHasTheSameMenuAndMarksItself() throws IOException {
        final Map<String, String> pages = pages();
        final String expected = only(MENU, "/", pages.get("/")).replace(" aria-current=\"page\"", "");
        pages.forEach((path, html) -> {
            assertEquals(expected, only(MENU, path, html).replace(" aria-current=\"page\"", ""), path);
            final List<String> marked = CURRENT.matcher(html).results().map(m -> m.group(1)).toList();
            assertEquals(path.equals("/404") ? List.of() : List.of(path), marked, path);
        });
    }

    @Test
    void thePrivacyPolicyHasTheStyleOfTheOtherPages() throws IOException {
        // It keeps a style sheet with a fixed name, the only one served while enrollment is closed.
        assertArrayEquals(Files.readAllBytes(STATIC.resolve("main.css")),
                Files.readAllBytes(STATIC.resolve("privacy.css")));
        pages().forEach((path, html) -> assertTrue(html.contains(path.equals("/privacy-policy")
                ? "<link rel=\"stylesheet\" href=\"/privacy.css\"/>" : "{{css|/main.css}}"), path));
    }

    @Test
    void theImpressumAndThePrivacyPolicyNameTheSameAddress() throws IOException {
        final Map<String, String> pages = pages();
        assertEquals(only(ADDRESS, "/impressum", pages.get("/impressum")),
                only(ADDRESS, "/privacy-policy", pages.get("/privacy-policy")));
    }

    @Test
    void linksWithinTheSiteResolve() throws IOException {
        final Map<String, String> pages = pages();
        pages.forEach((path, html) -> LINK.matcher(html).results().map(m -> m.group(1))
                .filter(link -> !link.startsWith("https://") && !link.startsWith("mailto:")).forEach(link -> {
            assertTrue(link.startsWith("/") || link.startsWith("#"), path + " " + link);
            final int hash = link.indexOf('#');
            final String target = hash == 0 ? path : hash < 0 ? link : link.substring(0, hash);
            final String page = pages.get(target);
            assertTrue(page != null || Files.isRegularFile(STATIC.resolve(target.substring(1))), path + " " + link);
            if (hash >= 0) {
                assertTrue(page != null && page.contains("id=\"" + link.substring(hash + 1) + "\""), path + " " + link);
            }
        }));
    }
}
