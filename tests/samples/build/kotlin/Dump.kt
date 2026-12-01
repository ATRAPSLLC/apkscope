// Prints the metadata of every class under a directory, and of the classes
// named after it (loaded from the class path), as kotlin-metadata-jvm reads
// it: one line per class (its JVM name and kind), then its name, functions
// and properties, classes in name order.
import java.io.File
import java.net.URLClassLoader
import kotlin.metadata.jvm.KotlinClassMetadata

fun main(args: Array<String>) {
    val root = File(args[0])
    val loader = URLClassLoader(arrayOf(root.toURI().toURL()))
    val classes = root.walk().filter { it.name.endsWith(".class") }
        .map { it.relativeTo(root).path.removeSuffix(".class").replace(File.separatorChar, '/') }
        .plus(args.drop(1)).sorted().toList()
    for (jvm in classes) {
        val cls = loader.loadClass(jvm.replace('/', '.'))
        val meta = cls.getAnnotation(Metadata::class.java) ?: continue
        val m = KotlinClassMetadata.readStrict(meta)
        println("class $jvm kind=${meta.kind}")
        when (m) {
            is KotlinClassMetadata.Class -> {
                println("  name ${m.kmClass.name}")
                m.kmClass.functions.forEach { println("  fun ${it.name}") }
                m.kmClass.properties.forEach { println("  val ${it.name}") }
            }
            is KotlinClassMetadata.FileFacade -> {
                m.kmPackage.functions.forEach { println("  fun ${it.name}") }
                m.kmPackage.properties.forEach { println("  val ${it.name}") }
            }
            is KotlinClassMetadata.MultiFileClassPart -> {
                m.kmPackage.functions.forEach { println("  fun ${it.name}") }
                m.kmPackage.properties.forEach { println("  val ${it.name}") }
            }
            is KotlinClassMetadata.MultiFileClassFacade -> {
                m.partClassNames.forEach { println("  part $it") }
            }
            is KotlinClassMetadata.SyntheticClass -> {
                m.kmLambda?.function?.let { println("  fun ${it.name}") }
            }
            else -> {}
        }
    }
}
