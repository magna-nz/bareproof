package bareproof.interop

import java.io.File
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/** JUnit skips a test that returns a value, without a word. In Kotlin that happens when `=` is followed by one. */
class EveryTestRunsTest {
    @Test
    fun `no test returns a value`() {
        val root = File(javaClass.protectionDomain.codeSource.location.toURI())
        val tests = root.walk().filter { it.name.endsWith("Test.class") }
            .map { Class.forName(it.relativeTo(root).path.removeSuffix(".class").replace(File.separatorChar, '.')) }
            .flatMap { it.declaredMethods.toList() }.filter { it.isAnnotationPresent(Test::class.java) }.toList()
        assertTrue(tests.size > 100) { "found only ${tests.size} tests" }
        assertEquals(emptyList<String>(), tests.filter { it.returnType != Void.TYPE }.map { "${it.declaringClass.simpleName}: ${it.name}" })
    }
}
