import java.io.File
import org.apache.tools.ant.taskdefs.condition.Os
import org.gradle.api.DefaultTask
import org.gradle.api.GradleException
import org.gradle.api.logging.LogLevel
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.TaskAction
import javax.inject.Inject
import org.gradle.process.ExecOperations

abstract class BuildTask : DefaultTask() {
    @get:Inject
    abstract val execOperations: ExecOperations

    @Input
    var rootDirRel: String? = null
    @Input
    var projectDir: String? = null
    @Input
    var target: String? = null
    @Input
    var release: Boolean? = null

    @TaskAction
    fun assemble() {
        val rootDirRel = rootDirRel ?: throw GradleException("rootDirRel cannot be null")
        val target = target ?: throw GradleException("target cannot be null")
        val release = release ?: throw GradleException("release cannot be null")

        val workDir = File(projectDir, rootDirRel)

        // Build tauri CLI arguments
        val tauriArgs = mutableListOf("android", "android-studio-script")
        if (logger.isEnabled(LogLevel.DEBUG)) tauriArgs.add("-vv")
        else if (logger.isEnabled(LogLevel.INFO)) tauriArgs.add("-v")
        if (release) tauriArgs.add("--release")
        tauriArgs.addAll(listOf("--target", target))

        if (Os.isFamily(Os.FAMILY_WINDOWS)) {
            // On Windows: find tauri.cmd in node_modules/.bin/, walking up from workDir
            val tauriCmd = findFileInAncestors(workDir, listOf(
                "node_modules/.bin/tauri.cmd",
                "node_modules/.bin/tauri.ps1"
            ))
            if (tauriCmd != null) {
                logger.lifecycle("Using tauri CLI: ${tauriCmd.absolutePath}")
                execOperations.exec {
                    workingDir(workDir)
                    executable(tauriCmd.absolutePath)
                    args(tauriArgs)
                }.assertNormalExitValue()
            } else {
                // Fallback: use cmd /c to run tauri from PATH
                execOperations.exec {
                    workingDir(workDir)
                    executable("cmd")
                    args(listOf("/c", "tauri") + tauriArgs)
                }.assertNormalExitValue()
            }
        } else {
            execOperations.exec {
                workingDir(workDir)
                executable("npx")
                args(listOf("tauri") + tauriArgs)
            }.assertNormalExitValue()
        }
    }

    private fun findFileInAncestors(startDir: File, relativePaths: List<String>): File? {
        var dir: File? = startDir
        while (dir != null) {
            for (rel in relativePaths) {
                val candidate = File(dir, rel)
                if (candidate.exists()) return candidate
            }
            dir = dir.parentFile
        }
        return null
    }
}
