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

package com.smushytaco.argonlane.lowlevel;

import com.smushytaco.argonlane.config.Argon2Parameters;
import com.smushytaco.argonlane.exception.MemoryAllocationException;
import com.smushytaco.argonlane.exception.MemoryLockException;
import com.smushytaco.argonlane.memory.MemoryLock;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.platform.MemoryLockResult;

import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.lang.ref.Reference;
import java.util.Objects;

/** Low-level filled state. Treat contents as secret until cleared or closed. */
public final class Argon2Blocks implements AutoCloseable {
    /** Size of one Argon2 block in bytes. */
    public static final int BLOCK_BYTES = 1024;
    /** Required native alignment in bytes for caller-supplied blocks and workspaces. */
    public static final int BLOCK_ALIGNMENT = 64;
    /** Number of 64-bit words per block. */
    public static final int WORDS_PER_BLOCK = BLOCK_BYTES / Long.BYTES;

    final Argon2Workspace space;

    /**
     * Reports whether the block storage was released.
     *
     * @return true after close
     */
    public boolean isClosed() {
        return space.isClosed();
    }

    /**
     * Reports the original allocation result even after close. Use {@link #isLocked()} for current state.
     * @return page lock outcome inherited by views, including any best-effort failure
     */
    public MemoryLockResult memoryLockResult() {
        return space.memoryLockResult();
    }

    /**
     * Reports whether the block pages are currently locked.
     *
     * @return true while open with a successful page lock
     */
    public boolean isLocked() {
        return space.isLocked();
    }

    Argon2Blocks(Argon2Workspace space) {
        this.space = space;
    }

    /**
     * Allocates an owned sequence of blocks.
     *
     * @param p Argon2 parameters
     * @return new storage owned by the caller
     * @throws MemoryAllocationException if native storage cannot be allocated
     */
    public static Argon2Blocks allocate(Argon2Parameters p) {
        return new Argon2Blocks(Argon2Workspace.allocate(p));
    }

    /**
     * Allocates filled-state storage with the requested page locking policy.
     *
     * @param p Argon2 parameters
     * @param lock page locking policy
     * @return new storage owned by the caller
     * @throws MemoryAllocationException if native storage cannot be allocated
     * @throws MemoryLockException if required page locking fails
     */
    public static Argon2Blocks allocate(Argon2Parameters p, MemoryLock lock) {
        return new Argon2Blocks(Argon2Workspace.allocate(p, lock));
    }

    /**
     * Borrows exclusively owned native memory and wipes it on close.
     * The starting address must be aligned to {@link #BLOCK_ALIGNMENT} bytes
     * and the size must be a positive multiple of {@link #BLOCK_BYTES}.
     *
     * @param memory exclusive working memory
     * @return a view that clears the borrowed storage on close
     */
    public static Argon2Blocks wrap(MemorySegment memory) {
        return new Argon2Blocks(Argon2Workspace.wrap(memory));
    }

    /**
     * Returns the block capacity.
     *
     * @return the block capacity
     */
    public long blockCount() {
        return space.blockCount();
    }

    private MemorySegment block(long index) {
        return space.idle().asSlice(Objects.checkIndex(index, blockCount()) * BLOCK_BYTES, BLOCK_BYTES);
    }

    /**
     * Reads one of 128 words from a block.
     *
     * @param index zero-based block index
     * @param word word index from 0 through 127
     * @return the selected 64-bit word
     */
    public long getWord(long index, int word) {
        synchronized (space) {
            try {
                return block(index).getAtIndex(ValueLayout.JAVA_LONG, word);
            } finally {
                Reference.reachabilityFence(space);
            }
        }
    }

    /**
     * Writes one word of a block.
     *
     * @param index zero-based block index
     * @param word word index from 0 through 127
     * @param value input value
     */
    public void setWord(long index, int word, long value) {
        synchronized (space) {
            try {
                block(index).setAtIndex(ValueLayout.JAVA_LONG, word, value);
            } finally {
                Reference.reachabilityFence(space);
            }
        }
    }

    /**
     * Copies a block. The destination is caller-owned.
     *
     * @param index zero-based block index
     * @param target target of the operation
     */
    @SuppressWarnings("unused")
    public void copyBlockTo(long index, MemorySegment target) {
        synchronized (space) {
            try {
                target.copyFrom(block(index));
            } finally {
                Reference.reachabilityFence(space);
            }
        }
    }

    /**
     * XORs the source block into the target. Identical indices clear that block.
     * Both indices are checked before any word is written.
     *
     * @param target destination block index
     * @param source source block index
     */
    public void xorBlock(long target, long source) {
        synchronized (space) {
            try {
                var destination = block(target);
                var input = block(source);
                for (int i = 0; i < WORDS_PER_BLOCK; i++) {
                    long value = destination.getAtIndex(ValueLayout.JAVA_LONG, i)
                            ^ input.getAtIndex(ValueLayout.JAVA_LONG, i);
                    destination.setAtIndex(ValueLayout.JAVA_LONG, i, value);
                }
            } finally {
                Reference.reachabilityFence(space);
            }
        }
    }

    /** Clears all blocks. */
    public void clear() {
        space.clear();
    }

    /** Clears and closes the storage. */
    @Override
    public void close() {
        space.close();
    }

    /**
     * Returns the logical size of the accessible block storage.
     *
     * @return the logical size of the accessible block storage
     */
    public MemorySize size() {
        return space.size();
    }

    /**
     * Returns the owned allocation including padding, or zero for borrowed storage.
     *
     * @return the owned allocation including padding, or zero for borrowed storage
     */
    public MemorySize allocationSize() {
        return space.allocationSize();
    }
}
