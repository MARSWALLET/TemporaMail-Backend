import { desc, eq } from 'drizzle-orm';
import type { Database } from './db.js';
import { blogPosts } from './schema.js';

export interface BlogPostRecord {
  readonly id: number;
  readonly slug: string;
  readonly title: string;
  readonly excerpt: string;
  readonly content: string;
  readonly coverImage: string;
  readonly author: string;
  readonly tags: readonly string[];
  readonly published: boolean;
  readonly publishedAt: Date | null;
  readonly createdAt: Date;
  readonly updatedAt: Date;
}

export interface CreateBlogPostInput {
  readonly slug: string;
  readonly title: string;
  readonly excerpt?: string;
  readonly content: string;
  readonly coverImage?: string;
  readonly author?: string;
  readonly tags?: readonly string[];
  readonly published?: boolean;
}

export interface UpdateBlogPostInput {
  readonly slug?: string;
  readonly title?: string;
  readonly excerpt?: string;
  readonly content?: string;
  readonly coverImage?: string;
  readonly author?: string;
  readonly tags?: readonly string[];
  readonly published?: boolean;
}

export interface BlogStore {
  listPublished(): Promise<readonly BlogPostRecord[]>;
  getPublishedBySlug(slug: string): Promise<BlogPostRecord | null>;
  listAll(): Promise<readonly BlogPostRecord[]>;
  getById(id: number): Promise<BlogPostRecord | null>;
  create(input: CreateBlogPostInput): Promise<BlogPostRecord>;
  update(id: number, input: UpdateBlogPostInput): Promise<BlogPostRecord | null>;
  delete(id: number): Promise<boolean>;
}

function mapRow(row: typeof blogPosts.$inferSelect): BlogPostRecord {
  return {
    id: row.id,
    slug: row.slug,
    title: row.title,
    excerpt: row.excerpt,
    content: row.content,
    coverImage: row.coverImage,
    author: row.author,
    tags: row.tags ?? [],
    published: row.published,
    publishedAt: row.publishedAt,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  };
}

export function createDbBlogStore(db: Database): BlogStore {
  return {
    async listPublished(): Promise<readonly BlogPostRecord[]> {
      const rows = await db
        .select()
        .from(blogPosts)
        .where(eq(blogPosts.published, true))
        .orderBy(desc(blogPosts.publishedAt), desc(blogPosts.createdAt));
      return rows.map(mapRow);
    },

    async getPublishedBySlug(slug: string): Promise<BlogPostRecord | null> {
      const rows = await db
        .select()
        .from(blogPosts)
        .where(eq(blogPosts.slug, slug.toLowerCase()))
        .limit(1);
      const row = rows[0];
      if (!row || !row.published) return null;
      return mapRow(row);
    },

    async listAll(): Promise<readonly BlogPostRecord[]> {
      const rows = await db
        .select()
        .from(blogPosts)
        .orderBy(desc(blogPosts.updatedAt), desc(blogPosts.createdAt));
      return rows.map(mapRow);
    },

    async getById(id: number): Promise<BlogPostRecord | null> {
      const rows = await db.select().from(blogPosts).where(eq(blogPosts.id, id)).limit(1);
      return rows[0] ? mapRow(rows[0]) : null;
    },

    async create(input: CreateBlogPostInput): Promise<BlogPostRecord> {
      const now = new Date();
      const isPublished = input.published ?? false;
      const [created] = await db
        .insert(blogPosts)
        .values({
          slug: input.slug.toLowerCase(),
          title: input.title,
          excerpt: input.excerpt ?? '',
          content: input.content,
          coverImage: input.coverImage ?? '',
          author: input.author?.trim() || 'TemporaMail Team',
          tags: input.tags ? [...input.tags] : [],
          published: isPublished,
          publishedAt: isPublished ? now : null,
          createdAt: now,
          updatedAt: now,
        })
        .returning();

      if (!created) {
        throw new Error('Failed to insert blog post');
      }
      return mapRow(created);
    },

    async update(id: number, input: UpdateBlogPostInput): Promise<BlogPostRecord | null> {
      const existing = await this.getById(id);
      if (!existing) return null;

      const now = new Date();
      const nextPublished = input.published ?? existing.published;
      const nextPublishedAt = nextPublished
        ? existing.publishedAt ?? now
        : null;

      const [updated] = await db
        .update(blogPosts)
        .set({
          ...(input.slug !== undefined ? { slug: input.slug.toLowerCase() } : {}),
          ...(input.title !== undefined ? { title: input.title } : {}),
          ...(input.excerpt !== undefined ? { excerpt: input.excerpt } : {}),
          ...(input.content !== undefined ? { content: input.content } : {}),
          ...(input.coverImage !== undefined ? { coverImage: input.coverImage } : {}),
          ...(input.author !== undefined ? { author: input.author.trim() || 'TemporaMail Team' } : {}),
          ...(input.tags !== undefined ? { tags: [...input.tags] } : {}),
          published: nextPublished,
          publishedAt: nextPublishedAt,
          updatedAt: now,
        })
        .where(eq(blogPosts.id, id))
        .returning();

      return updated ? mapRow(updated) : null;
    },

    async delete(id: number): Promise<boolean> {
      const deleted = await db
        .delete(blogPosts)
        .where(eq(blogPosts.id, id))
        .returning({ id: blogPosts.id });
      return deleted.length > 0;
    },
  };
}
