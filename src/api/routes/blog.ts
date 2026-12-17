import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import type { BlogStore } from '../../storage/blogStore.js';
import { ApiError } from '../errors.js';

export interface BlogRoutesDependencies {
  readonly blogStore: BlogStore;
}

const slugParamSchema = z.object({
  slug: z
    .string()
    .trim()
    .toLowerCase()
    .min(1)
    .max(200)
    .regex(/^[a-z0-9-]+$/),
});

export async function registerBlogRoutes(
  app: FastifyInstance,
  deps: BlogRoutesDependencies,
): Promise<void> {
  const { blogStore } = deps;

  // GET /api/v1/blog — public list of published blog posts
  app.get('/blog', async () => {
    const posts = await blogStore.listPublished();
    return {
      posts: posts.map((p) => ({
        id: p.id,
        slug: p.slug,
        title: p.title,
        excerpt: p.excerpt,
        coverImage: p.coverImage,
        author: p.author,
        tags: p.tags,
        publishedAt: p.publishedAt?.toISOString() ?? p.createdAt.toISOString(),
        updatedAt: p.updatedAt.toISOString(),
      })),
    };
  });

  // GET /api/v1/blog/:slug — public single published blog post
  app.get('/blog/:slug', async (request) => {
    const { slug } = slugParamSchema.parse(request.params);
    const post = await blogStore.getPublishedBySlug(slug);
    if (!post) {
      throw new ApiError(404, 'BLOG_POST_NOT_FOUND', 'Blog post not found');
    }
    return {
      id: post.id,
      slug: post.slug,
      title: post.title,
      excerpt: post.excerpt,
      content: post.content,
      coverImage: post.coverImage,
      author: post.author,
      tags: post.tags,
      publishedAt: post.publishedAt?.toISOString() ?? post.createdAt.toISOString(),
      updatedAt: post.updatedAt.toISOString(),
    };
  });
}
