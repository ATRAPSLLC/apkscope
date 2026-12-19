// The Kotlin fixture: one declaration of each kind the metadata records
// (with Multi1.kt and Multi2.kt, a multi-file class; lambdas are compiled as
// classes, synthetic classes with a payload).
@file:JvmName("AppKt")

package org.dexscope.kt

/** A class with properties, functions, a companion object and a nested class. */
class Greeter(val name: String) {
    var count: Int = 0

    fun greet(): String = "hello $name ${count++}"

    companion object {
        fun create(): Greeter = Greeter("x")
    }

    class Box<T>(val value: T) {
        fun get(): T = value
    }
}

/** An enum, a data class, an object and an interface. */
enum class Color { RED, GREEN }

data class Point(val x: Int, val y: Int)

object Registry {
    val items = mutableListOf<String>()

    fun register(s: String) = items.add(s)
}

interface Shape {
    fun area(): Double
}

/** Top-level declarations: a file facade. */
val topLevel = 42

fun <T> List<T>.second(): T = this[1]

/** A `when` over an enum: a synthetic `$WhenMappings` class without a payload. */
fun describe(c: Color): String = when (c) {
    Color.RED -> "red"
    Color.GREEN -> "green"
}

/**
 * Parameters only their null checks name: a release build keeps no debug info
 * naming them, and the compiler passes each non-null reference parameter's
 * name to `Intrinsics.checkNotNullParameter`. `count`, an `Int`, is checked by
 * nothing and stays unnamed.
 */
fun joined(first: String, rest: List<String>, count: Int): String =
    first + rest.joinToString() + count

/**
 * Platform results a non-null Kotlin type holds: the compiler checks each with
 * `Intrinsics.checkNotNullExpressionValue`, the platform's types being unknown
 * to it. The framework states that `Integer.toString` never returns null and
 * that `Character.getName` may.
 */
fun spelled(n: Int): String {
    val digits: String = Integer.toString(n)
    val name: String = Character.getName(n)
    return digits + name
}

fun main() {
    val add = { x: Int -> x + topLevel }
    println(Greeter.create().greet() + add(1) + listOf(1, 2).second() + describe(Color.RED) + Point(1, 2))
    Registry.register("a")
    println(joined("a", listOf("b"), 1))
    println(spelled(65))
}
