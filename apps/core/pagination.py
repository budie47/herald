from django.core.paginator import Paginator

PAGE_SIZES = [10, 25, 50, 100]


def paginate(request, queryset, default=25):
    try:
        size = int(request.GET.get("size", default))
    except ValueError:
        size = default
    if size not in PAGE_SIZES:
        size = default
    page = Paginator(queryset, size).get_page(request.GET.get("page"))
    return page, size
