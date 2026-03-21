plugins {
    java
}

group = "ninja.ssrf"
version = "1.0.0"

repositories {
    mavenCentral()
}

java {
    sourceCompatibility = JavaVersion.VERSION_11
    targetCompatibility = JavaVersion.VERSION_11
}

dependencies {
    compileOnly("net.portswigger.burp.extender:burp-extender-api:2.3")
}

tasks.named<Jar>("jar") {
    archiveBaseName.set("Ninja_SSRF")
    archiveVersion.set(version.toString())
    manifest {
        attributes(
            "Implementation-Title" to "Ninja SSRF",
            "Implementation-Version" to version,
            "Main-Class" to "ninja.ssrf.BurpExtender"
        )
    }
    doLast {
        val jarFile = archiveFile.get().asFile
        val parentDir = layout.projectDirectory.dir("..").asFile
        val dest = File(parentDir, jarFile.name)
        jarFile.copyTo(dest, overwrite = true)
        logger.lifecycle("Copied ${jarFile.name} to parent directory: ${parentDir.absolutePath}")
    }
}

tasks.register<Jar>("fatJar") {
    archiveBaseName.set("Ninja_SSRF")
    archiveVersion.set(version.toString())
    duplicatesStrategy = DuplicatesStrategy.EXCLUDE
    from(sourceSets.main.get().output)
    from(configurations.runtimeClasspath.get().map { if (it.isDirectory) it else zipTree(it) })
    exclude("**/burp/**")
    manifest {
        attributes(
            "Implementation-Title" to "Ninja SSRF",
            "Implementation-Version" to version,
            "Main-Class" to "ninja.ssrf.BurpExtender"
        )
    }
    doLast {
        val jarFile = archiveFile.get().asFile
        val parentDir = layout.projectDirectory.dir("..").asFile
        val dest = File(parentDir, jarFile.name)
        jarFile.copyTo(dest, overwrite = true)
        logger.lifecycle("Copied ${jarFile.name} to parent directory: ${parentDir.absolutePath}")
    }
}
